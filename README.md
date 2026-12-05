# Genesis v2.0.0 — Suíte Criptográfica Independente Pós-Quântica

**Genesis** é uma biblioteca C (`libgenesis`) e ferramenta de linha de comando (`genesis`) **100% independente** (sem dependências de bibliotecas criptográficas externas), voltada para cifragem de alta velocidade, integridade autenticada, assinatura digital pós-quântica e emissão de certificados digitais com cadeia certificadora.

---

## Visão Geral das Técnicas (Resumo de Funcionamento)

Toda a suíte opera sobre um **motor criptográfico próprio de 2048 bits**, combinando desempenho em software com resistência a ataques clássicos e à computação quântica:

- **Chave Mestra de 2048 bits e Derivação por Domínio**: cada finalidade (cifragem, autenticação AEAD, assinatura) utiliza subchaves derivadas com separação criptográfica de domínios, evitando correlação entre operações.
- **Cifra de Fluxo ARX-CTR em Tempo Constante**: cifra de fluxo em modo contador com *feed-forward* irreversível (sem tabela secreta S-Box, imune a *cache-timing*), operando em ~2 GB/s com suporte a papéis cliente/servidor (`C2S`/`S2C`) e nonces independentes por direção.
- **AEAD (*Encrypt-then-MAC*)**: cifra os dados com nonce único de 192 bits e gera uma tag de autenticação de 256 bits cobrindo cabeçalhos (AAD) e texto cifrado, validada em tempo constante antes da decifragem.
- **`Genesis-Hash` (512 bits)**: função de hash criptográfico próprio baseada em construção de esponja, com suporte a *streaming* e ampla margem pós-quântica.
- **`Genesis-PQSign` (Assinatura Assimétrica Pós-Quântica)**: esquema de chave pública/privada baseado exclusivamente em hash (cadeias *one-time* com checksum + árvore de Merkle), imune ao algoritmo de Shor em computadores quânticos, com chaves compactas (pública de 72 bytes) e verificação ultrarrápida.
- **Certificados Digitais e Cadeia Certificadora (PKI)**: certificados em formato PEM legível com campos padrão (CN, Organização, País/Estado/Cidade, Email, Serial de 128 bits, Validade UTC, SANs `DNS:/EMAIL:/IP:` e flags de uso para CA, Hospedagem/Web, Email, Cliente e CodeSign), suportando cadeias multinível (*Root CA → CA Intermediária → Certificado de Serviço*).

---

## Instalação (Debian 13 `trixie` / `amd64`)

### Opção 1 — Via Repositório APT Oficial (Recomendado)

```bash
# 1. Instalar a chave GPG do repositório Schip
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsS https://deb.schip.com.br/schip-archive-keyring.asc | sudo tee /etc/apt/keyrings/schip.asc >/dev/null

# 2. Adicionar o repositório
printf '%s\n' 'deb [arch=amd64 signed-by=/etc/apt/keyrings/schip.asc] https://deb.schip.com.br trixie main' \
  | sudo tee /etc/apt/sources.list.d/schip.list >/dev/null

# 3. Instalar a biblioteca (runtime + CLI) e o pacote de desenvolvimento
sudo apt update
sudo apt install libgenesis libgenesis-dev
```

### Opção 2 — Instalação Direta pelos Pacotes `.deb` deste Repositório

```bash
sudo dpkg -i debs/libgenesis_2.0.0_amd64.deb debs/libgenesis-dev_2.0.0_amd64.deb
```

**O que é instalado:**
- **`libgenesis`**: biblioteca compartilhada `/usr/lib/schip/libgenesis.so.2.0.0` (registrada no `ldconfig`) e a CLI `/usr/bin/genesis`.
- **`libgenesis-dev`**: header `/usr/include/schip/genesis.h` (e `/usr/include/genesis.h`), biblioteca estática `/usr/lib/schip/libgenesis.a` e arquivo `pkg-config` (`/usr/lib/pkgconfig/libgenesis.pc`).

---

## Guia Rápido de Operação via CLI (`genesis`)

### 1. Chave Simétrica de 2048 bits, Hash 512 e Cifragem Autenticada (AEAD)

```bash
# Gerar chave simétrica de 2048 bits (salva em formato PEM com permissão 0600)
genesis keygen chave.gcert

# Calcular Genesis-Hash 512 de um arquivo
genesis hash /etc/hosts

# Cifrar e autenticar (AEAD: nonce 192 bits + tag 256 bits)
echo "Mensagem secreta de teste" > mensagem.txt
genesis seal chave.gcert mensagem.txt mensagem.sealed

# Verificar integridade e decifrar
genesis open chave.gcert mensagem.sealed mensagem_restaurada.txt
diff -u mensagem.txt mensagem_restaurada.txt
```

### 2. Assinatura Digital Assimétrica Pós-Quântica (`Genesis-PQSign`)

```bash
# Gerar par de chaves pós-quânticas (pública: 72 B | privada: 140 B | até 1.048.576 assinaturas)
genesis pq-keygen autor.pub autor.priv

# Assinar um arquivo (o índice da chave privada é atualizado automaticamente em autor.priv)
genesis pq-sign autor.priv mensagem.txt mensagem.sig

# Verificar usando APENAS a chave pública
genesis pq-verify autor.pub mensagem.txt mensagem.sig
```

> **Atenção operacional:** a assinatura pós-quântica baseada em árvore de Merkle mantém um contador de uso (`INDEX`) dentro do arquivo `.priv`. **Nunca reutilize uma cópia antiga do arquivo `.priv`** após assinar; a CLI já salva o índice atualizado automaticamente a cada chamada de `pq-sign`, `ca-init` ou `cert-issue`.

### 3. Cadeia Certificadora (Root CA → CA Intermediária → Hospedagem Web / Email)

```bash
# 1. Criar Root CA autoassinada (validade de 10 anos)
genesis pq-keygen root.pub root.priv
genesis ca-init root.pub root.priv "Minha Root CA" "Minha Organizacao" root.gxcert 3650

# 2. Criar CA Intermediária assinada pela Root CA (validade de 5 anos)
genesis pq-keygen inter.pub inter.priv
genesis cert-issue inter.pub root.gxcert root.priv \
  "CA Servicos Web e Email" "Minha Organizacao" "" ca inter.gxcert 1825

# 3. Emitir certificado de serviço para hospedagem + email (validade de 1 ano)
genesis pq-keygen srv.pub srv.priv
genesis cert-issue srv.pub inter.gxcert inter.priv \
  "mail.exemplo.com.br" "Exemplo Ltda" \
  "DNS:exemplo.com.br,DNS:www.exemplo.com.br,DNS:mail.exemplo.com.br,EMAIL:admin@exemplo.com.br" \
  server,email srv.gxcert 365

# 4. Montar o arquivo fullchain (folha + intermediária) e validar toda a cadeia
cat srv.gxcert inter.gxcert > fullchain.gxcert
genesis cert-verify fullchain.gxcert root.gxcert server,email
```

Flags de uso disponíveis em `<usage>` (separadas por vírgula): `ca`, `server`, `client`, `email`, `codesign`, `encrypt`.

---

## Testando os Exemplos em C (`examples/`)

Com `libgenesis` e `libgenesis-dev` instalados, você pode compilar e executar todos os 6 exemplos funcionais de uma vez:

```bash
make -C examples test
```

Ou compilar qualquer programa individualmente usando `pkg-config`:

```bash
cc examples/03_aead_seal_open.c $(pkg-config --cflags --libs libgenesis) -o 03_aead_seal_open
./03_aead_seal_open
```

### Lista de Exemplos Incluídos

| Arquivo | Recurso Demonstrado |
| :--- | :--- |
| `examples/01_hash.c` | `Genesis-Hash 512` (*one-shot*, *streaming* e efeito avalanche) |
| `examples/02_stream_duplex.c` | Cifra de fluxo full-duplex (`Tgenesis_init_duplex`, `crypt`, `decrypt`) com blocos desalinhados |
| `examples/03_aead_seal_open.c` | AEAD (*Encrypt-then-MAC* com `Tgenesis_seal`/`Tgenesis_open`, AAD e rejeição de adulteração) |
| `examples/04_sym_sign.c` | Assinatura simétrica de 512 bits (`Tgenesis_sign`/`Tgenesis_verify`, *one-shot* e *streaming*) |
| `examples/05_pq_sign.c` | Assinatura assimétrica pós-quântica `Genesis-PQSign` (par pública/privada e persistência PEM) |
| `examples/06_pki_chain.c` | Cadeia PKI de 3 níveis (`Root CA → Intermediária → Serviço Web/Email` + `fullchain`) |

---

## Referência Rápida da API C (`#include <genesis.h>`)

### Constantes e Códigos de Retorno
- Tamanhos: `GENESIS_KEY_BYTES` (256 B / 2048 bits), `GENESIS_NONCE_BYTES` (24 B / 192 bits), `GENESIS_HASH_BYTES` (64 B / 512 bits), `GENESIS_TAG_BYTES` (32 B / 256 bits), `GENESIS_SIG_BYTES` (64 B / 512 bits), `GENESIS_PQ_MAX_SIGS` (1.048.576).
- Retornos: `GENESIS_OK` (`0`), `GENESIS_ERR` (`-1`), `GENESIS_ERR_IO` (`-2`), `GENESIS_ERR_FORMAT` (`-3`), `GENESIS_ERR_ENTROPY` (`-4`), `GENESIS_ERR_AUTH` (`-5`), `GENESIS_ERR_EXHAUSTED` (`-6`), `GENESIS_ERR_EXPIRED` (`-7`).

### Principais Funções
- **Chave 2048 bits e Nonce**: `Tgenesis_cert_generate`, `Tgenesis_cert_save`, `Tgenesis_cert_load`, `Tgenesis_cert_wipe`, `Tgenesis_nonce_generate`.
- **Hash 512 bits**: `Tgenesis_hash`, `Tgenesis_hash_init`, `Tgenesis_hash_update`, `Tgenesis_hash_final`.
- **Assinatura Simétrica (512 bits)**: `Tgenesis_sign`, `Tgenesis_verify`, `Tgenesis_sign_init`, `Tgenesis_sign_update`, `Tgenesis_sign_final`.
- **Cifra de Fluxo**: `Tgenesis_init_role`, `Tgenesis_init_duplex`, `Tgenesis_crypt`, `Tgenesis_decrypt`, `Tgenesis_wipe`.
- **AEAD**: `Tgenesis_seal`, `Tgenesis_open`.
- **Assinatura Pós-Quântica (`Genesis-PQSign`)**: `Tgenesis_pq_keygen`, `Tgenesis_pq_cache_init/wipe`, `Tgenesis_pq_sign`, `Tgenesis_pq_sign_cached`, `Tgenesis_pq_sign_file` (com trava `flock` + escrita atômica), `Tgenesis_pq_verify`, `Tgenesis_pq_pub_save/load`, `Tgenesis_pq_priv_save/load`, `Tgenesis_pq_priv_wipe`, `Tgenesis_pq_pub_fingerprint`.
- **Certificados e PKI**: `Tgenesis_xcert_issue`, `Tgenesis_xcert_issue_file`, `Tgenesis_xcert_verify`, `Tgenesis_xcert_match_host`, `Tgenesis_xcert_verify_chain`, `Tgenesis_xcert_verify_chain_ex`, `Tgenesis_xcert_save/load`, `Tgenesis_xcert_chain_save/load`, `Tgenesis_xcert_encode_wire/decode_wire`.

---

## Desempenho de Referência (Intel Core i7-9700, Debian 13, 64 MB)

| Operação | Taxa / Tempo (v2.0.0) |
| :--- | ---: |
| `Tgenesis_crypt` / `Tgenesis_decrypt` | **2.047 / 2.030 MB/s** |
| `Genesis-Hash 512` / `Genesis-Sign 512` | **1.530 / 1.557 MB/s** |
| AEAD `Tgenesis_seal` / `Tgenesis_open` | **881 / 879 MB/s** *(4 KB: 657 MB/s, 5,9 µs/pkt)* |
| `Genesis-PQSign` Hypertree (1M sigs) `sign_cached` / `verify` | **0,047 ms / 0,083 ms** *(~12.000 verificações/s)* |
| Validação de cadeia PKI (3 níveis) | **0,248 ms** *(~4.031/s)* |

---

## Autoria, Licença e Suporte

- **Autor e Titular**: Eurico Schmidt (`euricosalvesschmidt@gmail.com`) · [Schip](https://www.schip.com.br)
- **Copyright**: `Copyright (c) 1988 Eurico Schmidt. Todos os direitos reservados.`
- **Licença**: Leia a [licença](LICENSE) antes de utilizar. A licença padrão prevê avaliação técnica e prova de conceito (PoC); uso comercial, em produção ou distribuição OEM requer o contrato indicado nela.
