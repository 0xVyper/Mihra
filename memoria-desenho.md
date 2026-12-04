# Memória — canal zero-trust em binário único (Go, Linux)

Data: 2026-12-04. Contexto: refatoração de um projeto antigo em Go ("espécie de SSH": requests timados via TCP/UDP/TLS, RSA transportando chave AES256 como segunda camada no handshake).

## 1. Diagnóstico do desenho antigo

| Antigo | Problema | Substituto |
|---|---|---|
| RSA transporta AES256 | Sem forward secrecy: vazou a RSA, abre todo o histórico capturado | ECDHE X25519 (+ ML-KEM-768 híbrido) via TLS 1.3 |
| "Segunda camada" AES | Provavelmente chave compartilhada embutida no binário → `strings` resolve | Sem segunda camada; QUIC já isola e cifra cada stream |
| TCP ou UDP ou TLS, cada um na mão | Três transportes, três handshakes | QUIC (UDP + TLS 1.3 + multiplexação). Fallback TCP+TLS 1.3 só se UDP bloqueado |
| Assinatura RSA | Lenta, nonce-sensível | Ed25519 |
| Timing fixo de requests | Fingerprint de tráfego | Keepalive/deadline por stream; padding + jitter dentro do stream se timing for segredo |

## 2. Estado da criptografia (2024–2026)

- TLS 1.3 (RFC 8446): só AEAD, handshake assinado inteiro (anti-downgrade), certs cifrados.
- QUIC (RFC 9000), DTLS 1.3 (RFC 9147).
- AEAD: AES-256-GCM, ChaCha20-Poly1305.
- Pós-quântico: FIPS 203 ML-KEM, 204 ML-DSA, 205 SLH-DSA (ago/2024). Go 1.24+: `X25519MLKEM768` default em `crypto/tls`. OpenSSH 9.x: `mlkem768x25519-sha256`.
- Motivo: harvest-now-decrypt-later.

## 3. Fluxo do binário único

- Subcomandos: `app serve` / `app connect` / `app keygen`. Mesmo `internal/transport` e `internal/proto` para os dois papéis.
- Identidade: Ed25519 por instalação, cert autoassinado. Autorização = pin de pubkey (allowlist estilo `authorized_keys`). Zero CA. Revogar = apagar linha.
- mTLS obrigatório, `MinVersion: VersionTLS13`, `Allow0RTT: false` (replay num canal de comandos é catastrófico).
- Streams: 1 controle (ping/open/close), N dados (exec, túnel, arquivo). Timeout por stream.
- Layout: `cmd/app/main.go`, `internal/transport`, `internal/proto`, `internal/server`, `internal/client`.
- Se o canal for shell/exec remoto: `golang.org/x/crypto/ssh` já entrega client+server num binário; só trocar KEX.

## 4. Threat model de rede

- Passivo: vê IP/porta/horário/volume/cadência/fingerprint QUIC; não vê conteúdo nem certs. Risco real = análise de tráfego (timing de teclas, tamanho de comandos). Mitigação na aplicação: padding, jitter, cover traffic.
- Captura + análise posterior: inútil por forward secrecy + ML-KEM. Exceto 0-RTT.
- Ativo (MITM): sem a chave privada não impersona; sem versão inferior não há downgrade; AEAD rejeita injeção. Só DoS.
- Onde quebra de verdade: chave no disco, bug no parser do protocolo próprio, `KeyLogWriter` esquecido, allowlist velha, log com payload.

## 5. Reverse do binário

- Kerckhoffs: binário = código público. Go é fácil de reversar (símbolos, strings, tipos em runtime).
- Reversar entrega protocolo, não identidade. Cliente clonado é rejeitado pela allowlist.
- Qualquer segredo embutido (PSK, chave, salt) morre em `strings`. "Signature de compilação / build gêmeo" = PSK com outro nome; pior que chave por máquina porque um vazamento compromete a frota e revogar exige recompilar.
- Packer / "só roda se me reconhecer" = DRM: decisão na máquina do atacante é decisão do atacante. Patch de 1 byte ou dump pós-decifra.
- O que pode estar embutido: pubkey do servidor, build ID (`-ldflags -X`) como sinal de versão mínima (política, não auth).
- Risco real do reverse: achar bug no parser. Length-prefix + schema fixo, `go test -fuzz` no decoder, autorização por comando, nunca `sh -c`.
- `garble` só atrasa; não é controle.

## 6. Zero trust de verdade: nó comprometido não entrega segredo durável nem o mapa

Camada 1 — nada no disco após boot
- Chave/config via `systemd` `LoadCredentialEncrypted=` → `$CREDENTIALS_DIRECTORY` (tmpfs do processo). Cifrado com chave de host em `/var/lib/systemd/credential.secret`; TPM opcional.
- `DynamicUser=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes NoNewPrivileges=yes MemoryDenyWriteExecute=yes SystemCallFilter=@system-service`.
- Logs sem peers/IPs; journal remoto. Lista de peers nunca escrita.

Camada 2 — memória (dificulta, não impede)
- `prctl(PR_SET_DUMPABLE, 0)`; Yama `ptrace_scope`.
- `memfd_secret()` (≥5.14, `secretmem.enable=1`) para a chave privada: fora do direct map, `/proc/pid/mem` e ptrace PEEKDATA falham (gup recusa secretmem).
- `mlock` + `MADV_DONTDUMP` (lib: `awnumar/memguard`). `ProtectProc=invisible ProcSubset=pid`.
- Go: heap não move; chave em `[]byte` heap, nunca em stack (stack é copiada). Zerar após uso.
- Limite: root + gdb lê registradores no momento do uso.

Camada 3 — segredo extraído vale minutos
- Cert X.509 TTL 1h, renovado automático. Padrão open-source: SPIFFE/SPIRE (SVIDs, node attestation por join token). Alternativa leve: coordenador próprio com CA.
- Par efêmero gerado em memória a cada renovação. Bootstrap single-use (consumido no primeiro uso).
- Autorização por request `(identidade, comando, alvo)`, não por conexão.
- Revogação = parar de renovar.

Camada 4 — nenhum nó conhece o mapa
- Coordenador entrega só os peers necessários, em memória, com TTL.
- Relay entre nós (estilo DERP): nó conhece o relay, não o par.
- Coordenador fora da malha, defendido separadamente.
- N nós comprometidos = N vizinhanças, nunca o grafo.

Fluxo de boot: systemd → creds tmpfs → PR_SET_DUMPABLE=0 + memfd_secret + par efêmero → mTLS bootstrap + CSR → cert 1h + peers TTL → zera bootstrap → renova a cada ~45 min → cada request autorizado.

Não fazer: anti-debug (`PTRACE_TRACEME`, `TracerPid`), packers. Contornáveis em minutos, chamam atenção em open-source, quebram ferramentas legítimas. Ver `paper-anti-antidebug-unpacking-process-hiding.md`.

Pergunta em aberto: existe coordenador no desenho ou é P2P puro? Sem coordenador, camada 4 muda e camada 3 fica mais difícil.
