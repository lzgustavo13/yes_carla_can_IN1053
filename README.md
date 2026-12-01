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

## Reprodução rápida (offline)

Se `n4s_env` já estiver preparado, execute `./3_reproduce_results.sh` na raiz
do projeto. O script usa o ambiente ativo ou localiza `n4s_env` pelo Conda.

Para preparar apenas a reprodução offline em Linux, instale o Conda e
execute os comandos abaixo uma vez, com acesso à internet para obter os
pacotes. Se o ambiente já existir, pule a criação.

```bash
conda create -n n4s_env python=3.9
conda activate n4s_env
python -m pip install -c requirements.txt python-can cantools matplotlib pytest
./3_reproduce_results.sh
```

O script roda com o CARLA fechado, sem GPU, acesso à internet, `sudo` ou
interfaces CAN ativas. Os testes usam dados sintéticos, barramentos em
memória e simulações de chamadas do sistema. As análises leem a
[captura de referência](results/can_defense_performance/20261014_160808/).

Cada execução cria `results/reproduction/AAAAMMDD_HHMMSS_<sufixo>/`. O
`resumo.txt` lista as etapas, as contagens dos testes, os arquivos gerados e
os logs de diagnóstico. O código de saída é `1` se alguma etapa falhar.
As demais etapas continuam quando suas dependências estão disponíveis.

| Saída | Conteúdo |
|---|---|
| `testes_*.log` | Testes de Replay, Fabrication, Privacy Leakage, gateway CAN e IRI. |
| `can_defense/comparison.{png,json}` | Gráfico e relatório geral dos quatro cenários. |
| `can_defense/comparison_vcan1.{png,json}` | Comparação em `vcan1` entre `MONITOR` e `PROTECT`. |
| `iri/can_*.csv` | IRI instantâneo e alerta suavizado nos quatro logs de decisões do gateway. |
| `privacy_leakage.log` | Disponibilidade do CSV GNSS e da imagem da trajetória versionados. |

Na análise offline, só a pista CAN está disponível. Na captura normal o IRI
fica em `0,000` e em `PROTECT` chega a `0,330`. Os CSVs de condução normal e
de aproximação do obstáculo registram medições feitas ao vivo no simulador.
Veja os [resultados de referência](#resultados-e-evidências).

## Demonstrações no simulador

### 1. Prepare o laboratório ao vivo

Use Linux x86_64 (Ubuntu/Debian), acesso a `sudo`, sessão gráfica e GPU com
Vulkan. O instalador prepara as ferramentas CAN, o ambiente Conda e o
servidor CARLA 0.9.15. Execute na raiz do projeto.

```bash
./0_install_dependencies.sh
```

Se o Conda acabou de ser instalado, abra outro terminal. Ative o ambiente
em cada terminal que executar comandos Python.

```bash
conda activate "${CONDA_ENV_NAME:-n4s_env}"
```

### 2. Rode o IRI ao vivo

No **terminal 1**, inicie o ambiente na raiz do projeto e aguarde a abertura
das janelas do cliente e dos controles.

```bash
./1_up_environment.sh --performance
```

No **terminal 2**, com o Conda ativo, crie uma pasta para a demonstração.
Com o radar desligado, rode a primeira análise e dirija em trecho livre.
Na janela de controles, **W** acelera, **S** freia e **A/D** viram. Depois,
ative o radar com **G** na janela do cliente CARLA e rode o segundo comando.
Aproxime-se em linha reta de um obstáculo no simulador e freie antes do contato.

```bash
mkdir -p results/iri
RUN_DIR="$(mktemp -d "results/iri/demo_$(date +%Y%m%d_%H%M%S)_XXXXXX")"
python iri_monitor_module.py --advisory --duration 30 --output "$RUN_DIR/normal.csv"
python iri_monitor_module.py --advisory --duration 30 --output "$RUN_DIR/obstaculo.csv"
```

Execute uma linha por vez. No terminal, compare `IRI` e `IRI_smooth`. No CSV,
veja `ttc_seconds`, `r_ttc`, `risk_level` e `advisory_level`. As contagens
dependem do percurso. O monitor imprime o caminho escolhido e acrescenta
um sufixo quando o CSV já existe.

### 3. Conecte a defesa ao IRI ao vivo

No **terminal 3**, com o Conda ativo e o laboratório aberto, inicie apenas um
gateway. Aguarde `READY` e copie o caminho mostrado em `log=`.

```bash
mkdir -p results/iri
GATEWAY_DIR="$(mktemp -d "results/iri/gateway_$(date +%Y%m%d_%H%M%S)_XXXXXX")"
sudo "$CONDA_PREFIX/bin/python" security_gateway_module.py --mode PROTECT --log "$GATEWAY_DIR/decisions.csv"
```

No **terminal 2**, substitua o caminho abaixo pelo CSV do gateway. Deixe o radar
ligado se quiser verificar as três fontes na mesma execução.

```bash
python iri_monitor_module.py --advisory --duration 30 \
  --gateway-log "results/iri/gateway_AAAAMMDD_HHMMSS_sufixo/decisions.csv" \
  --output "$RUN_DIR/tres_pistas.csv"
```

Confira `curv_available`, `ttc_available` e `can_available` no CSV. Com
tráfego normal, `r_can=0` é esperado mesmo quando `can_available=True`.

### 4. Registre a trajetória GNSS do simulador

No **terminal 2**, com o CARLA aberto, execute a captura passiva e dirija
por 30 segundos. O comando grava `gnss.csv` e `gnss_route.png` na pasta da
demonstração.

```bash
./scripts/demo_privacy_leakage.sh --output "$RUN_DIR/gnss.csv"
```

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
