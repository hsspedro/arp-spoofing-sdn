# Detecção e Mitigação de ARP Spoofing em Redes SDN

Este repositório contém a implementação e os experimentos desenvolvidos no Trabalho de Conclusão de Curso, cujo objetivo é avaliar mecanismos de detecção e mitigação de ataques ARP Spoofing em redes definidas por software (SDN).

O trabalho compara duas arquiteturas:

- **Sem controlador:** monitoramento externo dos pacotes ARP utilizando Scapy, com análise periódica e instalação de regras no Open vSwitch.
- **Com controlador:** detecção e mitigação integradas ao controlador POX, utilizando eventos OpenFlow para analisar os pacotes e instalar regras de bloqueio.

## Tecnologias utilizadas

- Python 3
- Mininet
- Open vSwitch (OVS)
- POX
- Scapy
- OpenFlow 1.0
- iperf
- pidstat
- Kali Linux

## Estrutura do projeto

```text
tcc-arp-spoofing-sdn/
├── README.md
├── arp_mitm_mitigation.py
├── arp_guard.py
└── run_experiment.py
```

| Arquivo | Descrição |
|---|---|
| `arp_mitm_mitigation.py` | Implementa a detecção e mitigação de ARP Spoofing sem controlador, utilizando Scapy. |
| `arp_guard.py` | Implementa a detecção e mitigação integrada ao controlador POX. |
| `run_experiment.py` | Automatiza a criação da topologia Mininet e a execução dos cenários experimentais. |

## Ambiente experimental

Os experimentos são executados em uma máquina virtual Kali Linux, utilizando Mininet e Open vSwitch.

As topologias seguem o modelo estrela, com um switch e três configurações de quantidade de hosts:

- 3 hosts;
- 10 hosts;
- 20 hosts.

Os dois primeiros hosts representam as vítimas do ataque, enquanto o último host atua como atacante.

O ataque é realizado com a ferramenta `arpspoof`, permitindo avaliar os efeitos do envenenamento ARP sobre a comunicação entre as vítimas.

## Requisitos

Antes de executar os experimentos, é necessário possuir:

- Kali Linux com acesso root;
- Python 3;
- Mininet;
- Open vSwitch;
- Scapy;
- POX;
- `iperf`;
- `dsniff`, que disponibiliza o comando `arpspoof`;
- `sysstat`, que disponibiliza o comando `pidstat`.

O POX deve estar disponível no diretório utilizado durante a execução. O script de automação utiliza, por padrão, `~/pox`.

## Execução dos experimentos

O script `run_experiment.py` automatiza as etapas de preparação da rede, execução dos ataques, aplicação dos mecanismos de defesa, medição de throughput e coleta de recursos computacionais.

Cada cenário considera três estados:

1. **Sem ataque:** comunicação legítima entre os hosts.
2. **Com ataque sem mitigação:** execução do ARP Spoofing com o mecanismo de defesa em modo `dry-run`.
3. **Com mitigação:** execução do ataque com o mecanismo de defesa ativo.

### Arquitetura sem controlador

Para executar o cenário com monitoramento externo utilizando Scapy:

```bash
sudo python3 run_experiment.py \
    --hosts 3 \
    --controller none \
    --monitor-script /home/kali/arp_mitm_mitigation.py \
    --runs 30 \
    --duration 30 \
    --out resultados_3_none.csv
```

### Arquitetura com controlador POX

Para executar o cenário utilizando o controlador POX:

```bash
sudo python3 run_experiment.py \
    --hosts 3 \
    --controller pox \
    --pox-dir /home/kali/pox \
    --runs 30 \
    --duration 30 \
    --out resultados_3_pox.csv
```

### Outras configurações de topologia

Para executar os cenários com 10 ou 20 hosts, basta alterar o parâmetro `--hosts` e o nome do arquivo de saída.

Exemplo:

```bash
sudo python3 run_experiment.py \
    --hosts 10 \
    --controller pox \
    --pox-dir /home/kali/pox \
    --runs 30 \
    --duration 30 \
    --out resultados_10_pox.csv
```

## Métricas avaliadas

Os experimentos consideram as seguintes métricas:

| Métrica | Descrição |
|---|---|
| Throughput | Vazão de comunicação medida pelo iperf, em Gbit/s. |
| Latência de detecção | Tempo entre o início do processamento do evento pelo mecanismo e a decisão de detecção. |
| Tempo de mitigação | Tempo necessário para aplicar a regra de bloqueio, considerando o retorno do comando no cenário Scapy e a confirmação por Barrier Reply no POX. |
| CPU | Percentual de utilização do processador pelo processo do mecanismo de defesa. |
| Memória | Memória residente (RSS), registrada em KB. |

As métricas de detecção e mitigação são registradas em arquivos CSV próprios de cada mecanismo. O throughput e os dados de utilização de recursos são registrados no arquivo de saída principal.

## Arquivos de resultados

Durante a execução, são gerados arquivos CSV para armazenar os resultados:

- `resultados_*.csv`: medições de throughput e utilização de recursos.
- `*_dry.csv`: registros de detecção durante o estado sem mitigação.
- `*_full.csv`: registros de detecção e ações de mitigação.

Os arquivos são utilizados na análise e comparação dos resultados experimentais.

## Observações

- Os experimentos devem ser executados com privilégios de administrador (`sudo`).
- O controlador POX deve estar instalado e disponível no caminho informado pelo parâmetro `--pox-dir`.
- O monitor Scapy deve estar disponível no caminho informado pelo parâmetro `--monitor-script`.
- O script encerra a topologia Mininet e os processos auxiliares ao finalizar a execução.
- A execução dos experimentos pode levar vários minutos, dependendo da quantidade de medições e da configuração da topologia.

## Trabalho acadêmico

Implementação desenvolvida como parte do Trabalho de Conclusão de Curso em Ciência da Computação, com foco na avaliação experimental de mecanismos de detecção e mitigação de ARP Spoofing em redes SDN.
