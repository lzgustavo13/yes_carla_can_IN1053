# YES, CARLA CAN — IN1053

Laboratório de cibersegurança veicular baseado no [YES, CARLA CAN](https://github.com/luigiluz/yes-carla-can).
O CARLA 0.9.15 publica telemetria e recebe controles em uma rede CAN virtual.
O [DBC](data/carla.dbc) define os quadros. O segmento `vcan0` atende o veículo e
seus sensores, e `vcan1` representa a entrada não confiável.

## O que foi feito

| Entrega | Implementação |
|---|---|
| **Replay / Impersonation** | Preserva a ordem e os intervalos relativos dos quadros capturados para reproduzir uma sequência. |
| **Fake Data Fabrication** | Cria quadros com valores de controle codificados e validados pelo DBC. |
| **Privacy Leakage** | Decodifica posições GNSS do simulador e exporta CSV e trajetória. |
| **Defesa contra CAN Injection** | O gateway inspeciona formato, origem por segmento e frequência. `MONITOR` registra violações e permite a passagem. `PROTECT` bloqueia violações e encaminha os quadros permitidos. [Política](data/can_gateway_policy.json) |
| **IRI e orientação ao operador** | O monitor combina sinais do veículo e decisões do gateway. A opção `--advisory` acrescenta um alerta suavizado e orientação por pista dominante, com o controle nas mãos do operador. |
| **Modo performance** | Perfil Town02_Opt, sem camadas opcionais, com janela de 800 × 450 e câmera limitada a 30 FPS no tempo de simulação. |

As implementações dos três cenários de segurança ficam em [attacks/](attacks/).
A defesa roda em [security_gateway_module.py](security_gateway_module.py) e
o monitor em [iri_monitor_module.py](iri_monitor_module.py).

### Como interpretar o IRI

A adaptação do [RAIL, de Wasif et al.](https://arxiv.org/abs/2601.11781) usa três
pistas entre 0 e 1.

- **CURV-lite (0,33)** mede a diferença entre a guinada estimada pelo comando de direção e a guinada medida pela IMU.
- **TTC (0,34)** estima risco a partir do menor tempo de contato entre os alvos frontais recentes do radar.
- **CAN (0,33)** reúne a severidade e a intensidade dos eventos recentes no CSV do gateway.

O IRI usa Noisy-OR ponderado, `1 − ∏(1 − peso × risco)`. A pista dominante tem
o maior produto `peso × risco`. O nível é `LOW` abaixo de 0,30, `WARNING`
de 0,30 até antes de 0,60 e `CRITICAL` a partir de 0,60.

O modo consultivo mantém o IRI instantâneo e acrescenta uma média móvel
exponencial com constante de 0,5 s. O alerta sobe nos limiares acima e recua
abaixo de 90% deles. A suavização reduz avisos breves e pode atrasar a
sinalização de uma aproximação rápida. Os parâmetros experimentais ficam em
[data/iri_config.json](data/iri_config.json).

## Como reproduzir

### 1. Instale e ative o ambiente

Para o laboratório ao vivo, use Linux x86_64 (Ubuntu/Debian), acesso a `sudo`,
sessão gráfica e GPU com Vulkan. O instalador prepara as ferramentas CAN,
o ambiente Conda `n4s_env` com Python 3.9 e o servidor CARLA 0.9.15.

```bash
git clone https://github.com/lzgustavo13/yes_carla_can_IN1053.git yes-carla-can
cd yes-carla-can
./0_install_dependencies.sh
```

Se você já clonou o projeto, comece pelo instalador. Se o Conda acabou de
ser instalado, abra outro terminal. Quem quiser apenas
rodar o passo 2 pode preparar o ambiente com `conda create -n n4s_env python=3.9`
e instalar [requirements.txt](requirements.txt) com `python -m pip install -r requirements.txt`
após ativá-lo, dispensando o download do servidor CARLA.

Nos terminais que executarem comandos Python, ative o ambiente na raiz do projeto.

```bash
conda activate "${CONDA_ENV_NAME:-n4s_env}"
python -c 'import can, cantools, matplotlib; print("Dependências OK")'
```

Se aparecer `No module named 'can'`, confira se o terminal está no `n4s_env`.
O pacote `python-can` é importado como `can`.

### 2. Confira os resultados gravados e rode os testes

Execute na raiz com o Conda ativo. Os comandos leem a
[captura de referência](results/can_defense_performance/20261014_160808/)
e salvam os novos CSVs e o relatório em uma pasta separada. Este passo
funciona com o CARLA fechado e sem interfaces CAN ativas.

```bash
CAPTURA="results/can_defense_performance/20261014_160808"
mkdir -p results/iri
RUN_DIR="$(mktemp -d results/iri/entrega_XXXXXX)"

python scripts/can_defense_report.py \
  "$CAPTURA/normal" "$CAPTURA/unprotected" "$CAPTURA/monitor" "$CAPTURA/protect" \
  --output "$RUN_DIR/defesa.png"

python iri_monitor_module.py --offline --advisory \
  --gateway-log "$CAPTURA/normal/decisions.csv" --output "$RUN_DIR/can_normal.csv"
python iri_monitor_module.py --offline --advisory \
  --gateway-log "$CAPTURA/protect/decisions.csv" --output "$RUN_DIR/can_protect.csv"

ls -lh "$RUN_DIR"
```

Compare as saídas com os [resultados de referência](#resultados-e-evidências).
O IRI fica em `0,000` na captura normal e chega a `0,330` em `PROTECT`.
As pistas de direção e radar ficam indisponíveis nesse modo offline.

O comando abaixo verifica Replay, Fabrication e Privacy Leakage com quadros
e barramentos simulados e testa a política do gateway e o IRI.

```bash
python -m pytest -q tests/test_replay_attack.py tests/test_fake_data_fabrication.py \
  tests/test_privacy_leakage.py tests/test_can_gateway.py tests/test_gateway_topology.py \
  tests/test_iri.py tests/test_iri_monitor.py
```

### 3. Rode o IRI ao vivo

No **terminal 1**, inicie o ambiente na raiz do projeto e aguarde as janelas
do cliente e dos controles abrirem. Se já estiver rodando, mantenha-o aberto.

```bash
./1_up_environment.sh --performance
```

No **terminal 2**, use a mesma sessão Conda e a pasta `RUN_DIR` do passo 2.
Com o radar desligado, rode o primeiro comando e dirija em trecho livre.
Na janela de controles, **W** acelera, **S** freia e **A/D** viram. Depois,
ative o radar com **G** na janela do cliente CARLA e rode o segundo comando.
Aproxime-se em linha reta de um obstáculo no simulador e freie antes do contato.

```bash
python iri_monitor_module.py --advisory --duration 30 --output "$RUN_DIR/normal.csv"
python iri_monitor_module.py --advisory --duration 30 --output "$RUN_DIR/obstaculo.csv"
```

Execute uma linha por vez. No terminal, compare `IRI` e `IRI_smooth`. No CSV,
veja `ttc_seconds`, `r_ttc`, `risk_level` e `advisory_level`. As contagens
dependem do percurso. O monitor imprime o caminho escolhido e acrescenta
um sufixo quando o CSV já existe.

### 4. Conecte a defesa ao IRI ao vivo

No **terminal 3**, com o Conda ativo e o laboratório aberto, inicie apenas um
gateway. Aguarde `READY` e copie o caminho mostrado em `log=`.

```bash
GATEWAY_LOG="results/iri/gateway_$(date +%Y%m%d_%H%M%S).csv"
sudo "$CONDA_PREFIX/bin/python" security_gateway_module.py --mode PROTECT --log "$GATEWAY_LOG"
```

No **terminal 2**, substitua o caminho abaixo pelo CSV do gateway. Deixe o radar
ligado se quiser verificar as três fontes na mesma execução.

```bash
python iri_monitor_module.py --advisory --duration 30 \
  --gateway-log "results/iri/gateway_AAAAmmdd_HHMMSS.csv" \
  --output "$RUN_DIR/tres_pistas.csv"
```

Confira `curv_available`, `ttc_available` e `can_available` no CSV. Com
tráfego normal, `r_can=0` é esperado mesmo quando `can_available=True`.

### 5. Encerre o laboratório

Encerre o monitor e o gateway com **Ctrl+C** antes de desligar. O gateway
restaura as rotas originais ao encerrar normalmente. Se houver recuperação
pendente, execute `sudo "$CONDA_PREFIX/bin/python" security_gateway_module.py --restore`
com o Conda ativo e as interfaces ainda presentes. Depois encerre o ambiente.

```bash
./2_down_environment.sh
```

## Resultados e evidências

### Defesa e trajetória GNSS

| Cenário | Quadros suspeitos em `vcan1` | Quadros correspondentes em `vcan0` |
|---|---:|---:|
| Sem proteção | 468 | 468 |
| `MONITOR` | 471 | 471 |
| `PROTECT` | **470** | **0** |

Em `PROTECT`, o gateway bloqueou os 470 quadros suspeitos e encaminhou 2.304
quadros autorizados, com zero erros de envio.
[Capturas e decisões](results/can_defense_performance/20261014_160808/) ·
[Resumo numérico](results/can_defense_performance/20261014_160808/comparison.json) ·
[Gráfico da defesa](results/can_defense_performance/20261014_160808/comparison.png)

O ensaio de Privacy Leakage registrou **1.449 posições** do simulador.
[CSV GNSS](results/privacy_leakage_trace.csv) ·
[Imagem da trajetória](results/privacy_leakage_trace_route.png).
Replay e Fabrication são verificados por testes com quadros simulados.

### IRI instantâneo e alerta suavizado

| Evidência | Amostras | `WARNING` instantâneo | `WARNING` suavizado |
|---|---:|---:|---:|
| [Condução normal no CARLA](results/iri/advisory_20261123_141155/normal.csv) | 120 | 17 | **0** |
| [Obstáculo no CARLA](results/iri/advisory_20261123_141155/obstaculo.csv) | 120 | 20 | **9** |
| [Captura de `PROTECT` analisada offline](results/iri/advisory_20261123_141155/can_protect.csv) | 63 | 41 | **37** |

No radar, o TTC chegou a **0,12 s** com `WARNING` instantâneo e o suavizado
abaixo do limiar naquele momento. Na captura CAN, o suavizado entrou em
`WARNING` e retornou a `LOW` ao fim dos eventos. O gráfico usa os três CSVs
da tabela e mostra o tempo relativo de cada execução.

![Comparação entre IRI instantâneo e suavizado nos três cenários](results/iri/advisory_20261123_141155/comparacao_iri.png)

## Limites da demonstração

Os resultados da defesa medem quadros e decisões na rede virtual. O CAN ID
e o segmento não autenticam o emissor. No IRI experimental, o CURV-lite usa
um ganho fixo, o radar estima aproximação radial e pistas indisponíveis
contribuem zero. Interprete o nível junto das colunas `*_available` e mantenha
o IRI instantâneo visível mesmo com o alerta suavizado.

[Licença MIT](LICENSE)
