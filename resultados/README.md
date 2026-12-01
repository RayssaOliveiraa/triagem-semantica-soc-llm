# Resultados

## `v6_principal/` — o resultado da dissertação

Configuração congelada **antes** do teste final: prompt v6, resposta direta,
11 exemplos de referência, temperatura 0, semente 42.

| Arquivo | O que contém |
|---|---|
| `prompts_final_300_if.json` | Os 300 alertas do pool do Isolation Forest, já serializados |
| `prompts_final_300_svm.json` | Os 300 alertas do pool do One-Class SVM |
| `resultados_prompts_final_300_if_F_v6_sem_cot_20261005_2223.json` | Saída do LLM, Isolation Forest — **209/300** |
| `resultados_prompts_final_300_svm_F_v6_sem_cot_20261005_2301.json` | Saída do LLM, One-Class SVM — **199/300** |
| `metricas_*.json` | Métricas das duas execuções, com modelo, few-shot, `temperature` e `seed` registrados |
| `matriz_confusao_*.csv` | Matriz de confusão de cada detector, sobre as sete categorias |
| `resumo_detectores_teste.csv` | Desempenho dos detectores no teste e redução de volume — sustenta a Tabela 3 |
| `recall_por_tipo_teste.csv` | Recall de cada detector por tipo de ataque — sustenta a Tabela 4 |
| `piloto_final_300_*_flow_ids.csv` | Os identificadores dos 300 alertas de cada pool, para rastrear qualquer alerta até o fluxo de origem |

Os `.csv` ao lado dos `.json` têm o mesmo conteúdo em formato de planilha, para
quem quiser abrir no Excel sem programar.

## `v8_sensibilidade/` — a reexecução com justificativas revisadas

Depois do teste final, uma auditoria das justificativas dos exemplos encontrou
termos inadequados em cinco deles (Quadro B.12 da dissertação). O mesmo teste
foi repetido sobre os mesmos 300 alertas, com as justificativas corrigidas e
todo o resto igual. A v6 permanece como resultado principal, porque foi
congelada antes do teste; a v8 entra como análise de sensibilidade.

| Arquivo | O que contém |
|---|---|
| `resultados_prompts_final_300_if_F_v6_sem_cot_20261104_1042.json` | v8, Isolation Forest — **213/300 (71,0%)** |
| `resultados_prompts_final_300_svm_F_v6_sem_cot_20261104_1122.json` | v8, One-Class SVM — **190/300 (63,3%)** |

> **Estes dois arquivos têm `v6_sem_cot` no nome, mas são a v8.** O script de
> execução manteve a etiqueta do experimento anterior. O que distingue é a
> data: `20261005` é v6, `20261104` é v8. Os nomes originais foram preservados
> porque são os que constam nos registros de execução do Apêndice E.

## `ablacao/` — a comparação entre versões de prompt

| Arquivo | O que contém |
|---|---|
| `resumo_rodadas.csv` | As 44 execuções de validação: versão do prompt, técnica, acertos, F1 macro, tempo, saldo do PHP. Sustenta a Tabela 5 e o Apêndice E. **Gerado por `src/reavaliar_extracao.py`**, não escrito à mão |
| `reavaliacao_divergencias.csv` | Os 20 fluxos em que os três extratores de categoria discordam, com a resposta do modelo ao lado. Sustenta a releitura das 200 respostas da Seção 5.3.1 |
| `metricas_*.json` | Métricas de cada rodada de validação, uma por arquivo: acertos, F1 macro, tempo, modelo, few-shot, `temperature` e `seed` |
| `matriz_confusao_*.csv` | Matriz de confusão da rodada correspondente |
| `prompts_piloto_50_novo_*.json` | Os pools de 50 alertas de validação da ablação |
| `prompts_val_101_300_*.json` | Os 200 alertas extras da comparação v6 × v7 da Seção 5.3.1 |

Os pools de ablação vêm do **conjunto de validação**, nunca do teste. Os 300
alertas finais vêm do **teste**, e nenhum deles coincide com os exemplos do
prompt nem com os alertas da ablação.

O nome de cada arquivo traz a data e a hora da execução, e é essa marca que liga
a linha do `resumo_rodadas.csv` ao `metricas_*.json` e à matriz de confusão da
mesma rodada. As respostas brutas destas rodadas de validação não estão
versionadas: a Tabela 5 e o Apêndice E reportam as métricas, que estão aqui.

---

## Formato dos arquivos de resultado

Cada arquivo `resultados_*.json` é uma lista de objetos, um por alerta:

| Campo | O que é |
|---|---|
| `flow_id_interno` | Identificador do fluxo no conjunto limpo |
| `label_verdadeiro` | Rótulo original do CIC-IDS2017 (`DoS Hulk`, `PortScan`, `BENIGN`…) |
| `categoria_esperada_gabarito` | Categoria da taxonomia, pelo mapeamento determinístico do Quadro 3 |
| `categoria_prevista_llm` | Categoria que o LLM atribuiu |
| `acertou` | Booleano: previsão igual ao gabarito |
| `n_rodadas_php` | Rodadas de Progressive-Hint Prompting (1 quando não se usa PHP) |
| `tempo_total_segundos` | Tempo de inferência daquele alerta |
| `justificativa_final` | Texto da justificativa devolvida pelo modelo |
| `historico_completo` | Todas as rodadas, quando há PHP |

### Reproduzir o número principal

```python
import json
d = json.load(open('v6_principal/resultados_prompts_final_300_if_F_v6_sem_cot_20261005_2223.json'))
print(sum(1 for r in d if r['acertou']), '/', len(d))     # 209 / 300
```

### Reproduzir o MCC

```python
from sklearn.metrics import matthews_corrcoef
y = [r['categoria_esperada_gabarito'] for r in d]
p = [r['categoria_prevista_llm'] for r in d]
print(round(matthews_corrcoef(y, p), 3))                   # 0.619
```
