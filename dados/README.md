# Dados

O CIC-IDS2017 **não é redistribuído** neste repositório, por tamanho e por
respeito aos termos de uso do Canadian Institute for Cybersecurity.

## Como obter

1. Acesse https://www.unb.ca/cic/datasets/ids-2017.html
2. Preencha o formulário de solicitação do conjunto.
3. Baixe a pasta `MachineLearningCSV` (os arquivos já processados pelo
   CICFlowMeter, um por dia da captura).
4. Coloque os arquivos `.csv` nesta pasta.

Ao final você deve ter, aqui:

```
dados/
├── Monday-WorkingHours.pcap_ISCX.csv
├── Tuesday-WorkingHours.pcap_ISCX.csv
├── Wednesday-workingHours.pcap_ISCX.csv
├── Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
├── Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
├── Friday-WorkingHours-Morning.pcap_ISCX.csv
├── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
└── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

## O que os notebooks fazem com eles

`notebooks/01_estagio1_exploracao.ipynb` concatena os arquivos e inspeciona os
rótulos. `notebooks/02_estagio1_limpeza.ipynb` remove nulos, infinitos e
duplicatas exatas, descarta o atributo `Destination Port` do vetor do detector
(para evitar vazamento) e grava as partições de treino, validação e teste.

As partições geradas **não são versionadas** — veja o `.gitignore`. Regenere-as
executando os notebooks na ordem.

## Observação sobre a qualidade do conjunto

Engelen, Timmerman e Lagerwerf (2021) documentaram problemas de rotulagem e de
geração de tráfego no CIC-IDS2017. A dissertação registra isso como limitação
na Seção 5.6.
