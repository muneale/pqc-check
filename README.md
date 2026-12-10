# pqc-check

**[English](#english) | [Italiano](#italiano)**

---

## English

Lightweight Bash scripts to check whether your **TLS/HTTPS** endpoints (including origin servers behind a CDN) and **SSH** clients/servers support and negotiate **Post-Quantum Cryptography (PQC)** hybrid key exchange.

### Why check key exchange?

The main risk today is **Harvest Now, Decrypt Later (HNDL)**: encrypted traffic captured today could be decrypted in the future once quantum computers are capable of breaking classical asymmetric cryptography. Hybrid post-quantum key exchange (`X25519MLKEM768` for TLS 1.3, `mlkem768x25519-sha256` / `sntrup761x25519-sha512` for SSH) protects session confidentiality right now.

> **Note on certificates & host keys:** Authentication (TLS certificates, SSH host keys, and signatures) is still classical almost everywhere. Even so, enabling PQC key exchange today already protects recorded traffic from future decryption.

### Requirements & Compatibility

- **OS:** Linux, macOS, and Windows via WSL (Git Bash works for TLS and remote SSH checks, except `--server`).
- **TLS script (`test-tls-pqc.sh`):** OpenSSL **≥ 3.5** locally, **or** Docker (using `--docker` to run inside an `alpine:edge` container without modifying your system).
- **SSH script (`test-ssh-pqc.sh`):** OpenSSH **≥ 9.0** (`sntrup761x25519-sha512`) or **≥ 9.9** (`mlkem768x25519-sha256`).

### Installation

```bash
git clone git@github.com:muneale/pqc-check.git
cd pqc-check
chmod +x test-tls-pqc.sh test-ssh-pqc.sh
```

---

### 1. TLS / HTTPS Check (`test-tls-pqc.sh`)

Performs two tests against a target domain:
1. **Test 1 (Server Support):** Forces `-groups X25519MLKEM768` (RFC 10024) to check whether the server supports PQC hybrid key exchange.
2. **Test 2 (Default Negotiation):** Runs a standard handshake without forcing groups to verify what is actually negotiated by default.

#### Usage

```bash
# Basic check
./test-tls-pqc.sh google.com

# Custom port
./test-tls-pqc.sh example.com:8443
./test-tls-pqc.sh -p 8443 example.com

# Bypass CDN and test the origin server directly (sends example.com as SNI)
./test-tls-pqc.sh --origin 203.0.113.10 example.com

# Run via Docker (alpine:edge) if local OpenSSL is < 3.5 or LibreSSL
./test-tls-pqc.sh --docker example.com

# Show full 'openssl s_client -brief' output
./test-tls-pqc.sh -v example.com
```

#### Options

| Option | Description |
| --- | --- |
| `-p, --port <port>` | Target port (default: `443`) |
| `-o, --origin <ip>` | Connect directly to the origin IP while sending `<domain>` as SNI (tests the CDN-to-origin leg) |
| `-g, --group <group>` | TLS 1.3 PQC group to force in Test 1 (default: `X25519MLKEM768`) |
| `-d, --docker` | Run OpenSSL inside an `alpine:edge` Docker container |
| `-v, --verbose` | Print full `openssl s_client -brief` output |
| `-h, --help` | Show help message |

You can also point to a specific OpenSSL ≥ 3.5 binary via `OPENSSL_BIN=/path/to/openssl`.

---

### 2. SSH Check (`test-ssh-pqc.sh`)

Covers three checks:
1. **Local SSH client:** Checks `ssh -V` and lists PQC algorithms supported by `ssh -Q kex`.
2. **Remote SSH server:** Connects with `ssh -v -S none -T` (disabling ControlMaster reuse) to inspect the actually negotiated `kex: algorithm`.
3. **Local `sshd` audit (`--server`):** Inspects `sshd -T` for effective `KexAlgorithms`. If PQC is missing, checks `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/` for hardcoded overrides and prints remediation instructions.

#### Usage

```bash
# Check local SSH client only
./test-ssh-pqc.sh

# Check local client + remote server negotiation
./test-ssh-pqc.sh git@github.com

# Custom port and identity file
./test-ssh-pqc.sh -p 2222 -i ~/.ssh/id_ed25519 admin@example.com

# Audit local sshd server configuration (requires root/sudo)
./test-ssh-pqc.sh --server

# Show detailed KEX debug lines
./test-ssh-pqc.sh -v git@github.com
```

#### Options

| Option | Description |
| --- | --- |
| `-p, --port <port>` | Remote SSH port (default: `22`) |
| `-i, --identity <file>` | SSH private key to use for the remote connection |
| `-s, --server` | Audit local `sshd` configuration (requires `sudo` or `root`) |
| `-v, --verbose` | Show detailed SSH KEX debug output |
| `-h, --help` | Show help message |

### Exit Codes

- `0` — Pass (PQC key exchange supported and negotiated by default)
- `1` — Fail or Partial (PQC not supported or not negotiated by default)
- `2` — Usage or prerequisite error (e.g., OpenSSL < 3.5 without `--docker`)

### License

Distributed under the [MIT License](LICENSE).

---

## Italiano

Script Bash leggeri per verificare se i tuoi endpoint **TLS/HTTPS** (inclusi i server di origine dietro CDN) e i tuoi client/server **SSH** supportano e negoziano lo scambio di chiavi ibrido **Post-Quantum (PQC)**.

### Perché verificare lo scambio di chiavi?

Il rischio principale oggi è il cosiddetto **Harvest Now, Decrypt Later (HNDL)**: il traffico cifrato intercettato oggi può essere conservato e decifrato in futuro, quando i computer quantistici saranno in grado di violare la crittografia asimmetrica classica. Lo scambio di chiavi ibrido post-quantum (`X25519MLKEM768` per TLS 1.3, `mlkem768x25519-sha256` / `sntrup761x25519-sha512` per SSH) protegge subito la riservatezza delle sessioni.

> **Nota su certificati e chiavi host:** L'autenticazione (certificati TLS, chiavi host SSH e firme) è ancora quasi ovunque classica. Nonostante ciò, attivare oggi lo scambio di chiavi post-quantum protegge comunque il traffico registrato da future decifrazioni.

### Requisiti e compatibilità

- **Sistema operativo:** Linux, macOS e Windows tramite WSL (Git Bash funziona per i controlli TLS e SSH remoto, tranne `--server`).
- **Script TLS (`test-tls-pqc.sh`):** OpenSSL **≥ 3.5** in locale, **oppure** Docker (usando `--docker` per eseguire il test in un container `alpine:edge` senza installare nulla sul sistema).
- **Script SSH (`test-ssh-pqc.sh`):** OpenSSH **≥ 9.0** (`sntrup761x25519-sha512`) o **≥ 9.9** (`mlkem768x25519-sha256`).

### Installazione

```bash
git clone git@github.com:muneale/pqc-check.git
cd pqc-check
chmod +x test-tls-pqc.sh test-ssh-pqc.sh
```

---

### 1. Verifica TLS / HTTPS (`test-tls-pqc.sh`)

Esegue due test sul dominio indicato:
1. **Test 1 (Supporto del server):** Forza `-groups X25519MLKEM768` (RFC 10024) per verificare se il server supporta lo scambio ibrido PQC.
2. **Test 2 (Negoziazione di default):** Esegue un handshake standard senza forzare i gruppi per verificare cosa viene negoziato davvero di default.

#### Utilizzo

```bash
# Verifica base
./test-tls-pqc.sh google.com

# Porta personalizzata
./test-tls-pqc.sh example.com:8443
./test-tls-pqc.sh -p 8443 example.com

# Salta la CDN e verifica direttamente il server di origine (invia example.com come SNI)
./test-tls-pqc.sh --origin 203.0.113.10 example.com

# Esegui tramite Docker (alpine:edge) se OpenSSL locale è < 3.5 o LibreSSL
./test-tls-pqc.sh --docker example.com

# Mostra l'output completo di 'openssl s_client -brief'
./test-tls-pqc.sh -v example.com
```

#### Opzioni

| Opzione | Descrizione |
| --- | --- |
| `-p, --port <port>` | Porta di destinazione (default: `443`) |
| `-o, --origin <ip>` | Si collega direttamente all'IP di origine inviando `<domain>` come SNI (testa il tratto CDN → origine) |
| `-g, --group <group>` | Gruppo TLS 1.3 PQC da forzare nel Test 1 (default: `X25519MLKEM768`) |
| `-d, --docker` | Esegue OpenSSL dentro un container Docker `alpine:edge` |
| `-v, --verbose` | Mostra l'output completo di `openssl s_client -brief` |
| `-h, --help` | Mostra il messaggio di aiuto |

Puoi anche indicare un binario specifico di OpenSSL ≥ 3.5 tramite `OPENSSL_BIN=/percorso/di/openssl`.

---

### 2. Verifica SSH (`test-ssh-pqc.sh`)

Esegue tre controlli:
1. **Client SSH locale:** Verifica la versione (`ssh -V`) ed elenca gli algoritmi PQC supportati da `ssh -Q kex`.
2. **Server SSH remoto:** Si connette con `ssh -v -S none -T` (evitando il riutilizzo di sessioni ControlMaster) per controllare l'algoritmo `kex: algorithm` effettivamente negoziato.
3. **Audit `sshd` locale (`--server`):** Controlla i `KexAlgorithms` effettivi tramite `sshd -T`. Se mancano gli algoritmi PQC, cerca eventuali configurazioni manuali in `/etc/ssh/sshd_config` e `/etc/ssh/sshd_config.d/` e suggerisce come rimediare.

#### Utilizzo

```bash
# Verifica solo il client SSH locale
./test-ssh-pqc.sh

# Verifica client locale + negoziazione con un server remoto
./test-ssh-pqc.sh git@github.com

# Porta personalizzata e chiave privata specifica
./test-ssh-pqc.sh -p 2222 -i ~/.ssh/id_ed25519 admin@example.com

# Controlla la configurazione del server sshd locale (richiede root/sudo)
./test-ssh-pqc.sh --server

# Mostra le righe di debug KEX dettagliate
./test-ssh-pqc.sh -v git@github.com
```

#### Opzioni

| Opzione | Descrizione |
| --- | --- |
| `-p, --port <port>` | Porta SSH remota (default: `22`) |
| `-i, --identity <file>` | Chiave privata SSH da usare per la connessione remota |
| `-s, --server` | Controlla la configurazione di `sshd` locale (richiede `sudo` o `root`) |
| `-v, --verbose` | Mostra l'output dettagliato di debug KEX |
| `-h, --help` | Mostra il messaggio di aiuto |

### Codici di uscita

- `0` — Superato (scambio di chiavi PQC supportato e negoziato di default)
- `1` — Fallito o parziale (PQC non supportato o non negoziato di default)
- `2` — Errore di utilizzo o prerequisiti mancanti (es. OpenSSL < 3.5 senza `--docker`)

### Licenza

Distribuito con [Licenza MIT](LICENSE).
