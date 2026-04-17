# Defesa do código — Plataforma de leilão eletrônico (redes e paralelismo)

Este documento resume **o que foi implementado**, **como demonstrar na aula** e **como relacionar o código aos requisitos** da atividade.

---

## 1. Objetivo do sistema

Implementar um **servidor de leilão** acessível pela **rede TCP/IP**, com **vários clientes simultâneos**, **notificações em tempo real** para todos os participantes, **validação de lances**, **encerramento com vencedor** e **histórico persistido em arquivo**. O cliente oferece **interface gráfica** para autenticação, lances e acompanhamento ao vivo.

---

## 2. Arquivos entregues

| Arquivo | Papel |
|---------|--------|
| `servidor_leilao.py` | Processo servidor: estado do leilão, sockets TCP/UDP, threads, broadcast, persistência |
| `cliente_leilao.py` | Aplicação cliente (Tkinter): conexão, painel, lances, área do leiloeiro |
| `crypto_sessao.py` | Criptografia opcional das mensagens (demonstração acadêmica) |
| `usuarios.json` | Base de usuários para autenticação (demonstração) |

---

## 3. Mapeamento: requisito da atividade → implementação

### 3.1 Comunicação TCP e UDP

- **TCP** (porta padrão `5500`): canal principal. Após o login, o cliente mantém a conexão aberta para enviar comandos (`bid`, `register_item`, etc.) e **receber mensagens enviadas pelo servidor** (estado, novo lance, leilão encerrado). Isso atende notificação em tempo real de forma confiável e ordenada por conexão.
- **UDP** (porta padrão `5501` no servidor): canal complementar. O servidor envia **datagramas curtos** (resumo de lance ou fechamento) para os endpoints UDP registrados pelos clientes. Demonstra uso de **UDP** além do TCP, com semântica “melhor esforço”, típica de alertas.

### 3.2 Gerenciamento de threads (conexões concorrentes)

**No servidor** (`servidor_leilao.py`):

- Uma **thread por cliente TCP** após `accept()`: cada cliente tem seu próprio laço de leitura (`_client_loop`), permitindo que vários participantes falem com o servidor ao mesmo tempo sem bloquear os demais na espera de `recv`.
- Uma **thread dedicada ao socket UDP** do servidor (`_udp_listener`): escuta registros opcionais e permite que o mesmo processo trate UDP em paralelo ao laço principal de `accept` no TCP.

**No cliente** (`cliente_leilao.py`):

- **Thread de recepção TCP**: lê o socket em segundo plano e enfileira linhas para a interface não travar.
- **Thread de recepção UDP**: recebe alertas e envia ao painel via fila.

**Por que isso é adequado em Python:** o servidor é predominantemente **I/O-bound** (rede). Em operações de socket, o interpretador costuma liberar o **GIL**, permitindo progresso concorrente entre threads. Para esta escala de trabalho (JSON leve por mensagem), o modelo é coerente com a disciplina.

### 3.3 Servidor de leilão

| Funcionalidade | Detalhe no código |
|----------------|-------------------|
| Estado (item, preço atual, líder) | Classe `AuctionState`; propriedades `current_price` e `leader` |
| Cadastrar item | Mensagem `register_item` (restrita ao usuário `admin`) |
| Receber lances com autor | Mensagem `bid`; objeto `Bid` com `author` = usuário autenticado |
| Informar compradores ao receber lance | `_notify_new_bid` → `_broadcast_tcp` + `_udp_broadcast` |
| Encerrar leilão | Mensagem `close_auction` (`admin`) → `_close_auction_and_persist` |
| Notificar vencedor e valor | Mensagem `auction_closed` para todos os clientes autenticados |
| Validar lances | Lance aceito somente se `valor ≥ preço_atual + incremento_mínimo` (garante avanço sobre o estado anterior) |
| Notificar todos sobre novos lances | Broadcast TCP (e resumo UDP) após lance válido |

### 3.4 Clientes

- Conexão com servidor: socket TCP + login JSON.
- Interface para lances: campo numérico + botão “Enviar lance”.
- Painel em tempo real: área de log alimentada por mensagens TCP (e linhas `[UDP]` quando aplicável).

### 3.5 Persistência

- Ao encerrar, o servidor grava um arquivo **JSON** em `historico_leiloes/` com item, todos os lances (autor, valor, timestamp), vencedor, preço final e quem encerrou.

### 3.6 Bônus — segurança

- **Autenticação:** `login` com verificação em `usuarios.json` (senha em texto ou, se configurado, PBKDF2 com `password_hash` + `salt`).
- **Criptografia:** flag `--cripto` no servidor e no cliente; mensagens encapsuladas como `ENC:` + payload tratado em `crypto_sessao.py` (demonstração; em produção usar TLS ou esquema auditado).

---

## 4. Fluxo sugerido para a demonstração (defesa)

1. **Máquina servidor:** `python servidor_leilao.py --host 0.0.0.0 --tcp-port 5500 --udp-port 5501`
2. Anotar o **IP** do servidor (`ipconfig` / `hostname -I`).
3. **Dois ou mais clientes** (pode ser outro PC na mesma rede): abrir `cliente_leilao.py`, preencher IP do servidor, portas TCP `5500` e UDP do servidor `5501`, conectar.
4. **Cliente `admin`:** cadastrar item com preço inicial e incremento mínimo.
5. **Compradores:** enviar um lance **válido** e um **inválido** (abaixo do mínimo) e mostrar o painel atualizando para **todos**.
6. **Admin:** encerrar leilão; mostrar a mensagem de vencedor e abrir o **JSON** gerado em `historico_leiloes/`.
7. (Opcional) Repetir com `--cripto` e arquivo `chave_sessao.txt` com a mesma chave nos dois lados.

**Firewall:** liberar entrada **TCP 5500** e **UDP 5501** no servidor, se necessário.

**Contas de exemplo** (`usuarios.json`):

- `admin` / `admin123` — leiloeiro (cadastra e encerra)
- `comprador1` … `comprador4` com senhas `comp1` … `comp4` em `usuarios.json`

---

## 5. Protocolo (visão geral)

Mensagens são **uma linha JSON por comando** (e, com `--cripto`, linha `ENC:` + Base64).

**Cliente → servidor (após login, exceto `login`):**

- `login` — credenciais
- `udp_subscribe` — porta local para receber UDP do servidor
- `register_item` — título, `starting_price`, `min_increment` (somente `admin`)
- `bid` — valor do lance
- `close_auction` — somente `admin`

**Servidor → cliente:**

- `ok` / `error`
- `state` — leilão + lista de lances
- `new_bid` — autor e valor do lance atual
- `auction_closed` — vencedor, preço, caminho do arquivo de log

---

## 6. Escopo e limitações (transparência na defesa)

- **Um processo servidor** centraliza o estado e a coordenação. O enunciado fala em “múltiplos servidores”; aqui a **distribuição** está nos **vários clientes na rede** e no **paralelismo por threads** no servidor. **Não** há replicação entre vários nós servidor (líder eleito, consenso, etc.) — seria evolução do trabalho.
- A criptografia implementada é **didática**; para sistema real recomenda-se **TLS** em cima do TCP.

---

## 7. Perguntas frequentes na banca (respostas curtas)

**“Onde estão as threads?”**  
No servidor: uma por conexão TCP aceita + uma para UDP. No cliente: recepção TCP e recepção UDP em threads separadas da GUI.

**“Por que TCP e UDP?”**  
TCP para comandos e notificações confiáveis na mesma sessão; UDP para exemplificar outro transporte e alertas leves (sem substituir o TCP para regras críticas do leilão).

**“Como garantem que dois lances simultâneos não corrompam o estado?”**  
Operações que alteram o leilão usam `threading.RLock` (`state_lock`) no servidor, serializando atualizações ao estado compartilhado.

**“Threads em Python funcionam?”**  
Sim para **I/O de rede** neste desenho; o gargalo não é CPU intensiva em Python puro.

---

## 8. Comandos rápidos

```bash
# Servidor (aceita conexões de outras máquinas)
python servidor_leilao.py --host 0.0.0.0 --tcp-port 5500 --udp-port 5501

# Cliente apontando para o IP do servidor
python cliente_leilao.py --host <IP_DO_SERVIDOR> --tcp-port 5500 --udp-server-port 5501

# Com criptografia (mesmo segredo: chave_sessao.txt ou variável AUCTION_KEY)
python servidor_leilao.py --host 0.0.0.0 --tcp-port 5500 --udp-port 5501 --cripto
python cliente_leilao.py --host <IP_DO_SERVIDOR> --tcp-port 5500 --udp-server-port 5501 --cripto
```

---

*Boa defesa.*
