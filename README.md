# Detecção e triagem semântica automatizada de anomalias em redes para SOCs

Código, prompts e resultados do Trabalho de Conclusão de Curso em Engenharia da
Computação (UABJ/UFRPE, 2026).

**Pipeline de quatro estágios:** detectores de anomalias de classe única
(Isolation Forest e One-Class SVM) reduzem o volume de alertas; um LLM local
(Llama 3.1 8B, via Ollama) categoriza os alertas que passam, segundo uma
taxonomia própria de sete categorias.

**Resultados principais**, sobre 523.588 fluxos de teste do CIC-IDS2017:

| | Isolation Forest | One-Class SVM |
|---|---|---|
| Redução do volume de alertas | 69,91% | 72,76% |
| Recall dos detectores | 0,5942 | 0,5957 |
| Concordância do LLM com o gabarito | 209/300 (69,7%) | 199/300 (66,3%) |
| MCC multiclasse | 0,619 | 0,587 |
| Tempo médio por alerta | 4,07 s | 4,07 s |

---

## Os dados não estão aqui

O CIC-IDS2017 não é redistribuído neste repositório. Baixe-o no
[Canadian Institute for Cybersecurity (UNB)](https://www.unb.ca/cic/datasets/ids-2017.html)
e siga as instruções de `dados/README.md`.

Os arquivos intermediários (partições de treino, validação e teste, matrizes
padronizadas, modelos treinados) também não são versionados: são grandes e
regeneráveis pelos notebooks. O `.gitignore` já os exclui.

---

## Qual arquivo sustenta qual número

Esta é a seção mais importante do repositório. Cada número da dissertação pode
ser reproduzido a partir do arquivo indicado.

| Número na dissertação | Onde está | Arquivo |
|---|---|---|
| Limpeza: 2.830.743 → 2.497.467 fluxos | Tabela 1 | `notebooks/02_estagio1_limpeza.ipynb` |
| Partição treino / validação / teste | Tabela 1 | `notebooks/02_estagio1_limpeza.ipynb` |
| Busca de hiperparâmetros do Isolation Forest | Tabela 2 | `notebooks/03_estagio2a_isolation_forest.ipynb` |
| Busca de hiperparâmetros do One-Class SVM | Tabela 2 | `notebooks/04_estagio2b_one_class_svm.ipynb` |
| Desempenho dos detectores e redução de volume | Tabela 3 | `resultados/v6_principal/resumo_detectores_teste.csv` |
| Recall por tipo de ataque | Tabela 4 | `resultados/v6_principal/recall_por_tipo_teste.csv` |
| Composição dos pools de 300 alertas | Quadro 4 | `notebooks/05_estagio2c_pool_final_300.ipynb` |
| Ablação do prompt (v2, v6, v7; com e sem CoT) | Tabela 5 | `resultados/ablacao/resumo_rodadas.csv`, gerado por `src/reavaliar_extracao.py` |
| **Resultado final: 209/300 e 199/300** | **Tabelas 6 e 7** | **`resultados/v6_principal/`** |
| Análise de sensibilidade v8: 213/300 e 190/300 | Seção 5.3.5 | `resultados/v8_sensibilidade/` |
| Alertas ultracurtos: 8,1% contra 78,6% | Tabelas 8 e 9 | `src/analises/checar_duracao.py` sobre `resultados/v6_principal/` |
| Os 200 alertas extras da comparação v6 × v7 | Seção 5.3.1 | `src/analises/gerar_validacao_101_300.py` |
| Os 11 exemplos do prompt final | Apêndice B | `prompts/exemplos_few_shot_v6_if.json` |
| As 21 execuções exploratórias (v1 a v4) | Apêndice E | `resultados/ablacao/resumo_rodadas.csv` |
| Releitura das 200 respostas com o extrator robusto | Seções 5.3.1 e 5.6 | `src/reavaliar_extracao.py` + `resultados/ablacao/reavaliacao_divergencias.csv` |

### Atenção: duas execuções compartilham o mesmo padrão de nome

Os arquivos do teste final trazem `F_v6_sem_cot` no nome, porque o script
manteve a etiqueta do primeiro experimento. **São duas execuções diferentes, e
só a data as distingue.** Antes de conferir qualquer número, veja a data:

| Data no nome | Modelo | Few-shot | Resultado | O que é |
|---|---|---|---|---|
| `20261005` | `llama3.1:8b` | v6 | **209/300** e **199/300** | **O resultado da dissertação** |
| `20261104` | `llama3.1:8b` | **v8** | 213/300 e 190/300 | Análise de sensibilidade |

O modelo e o arquivo de few-shot de cada execução estão registrados no
`metricas_*.json` correspondente, nos campos `modelo` e `few_shot`. Confira por
ali em caso de dúvida.

Os nomes originais dos arquivos foram preservados porque são os que constam nos
registros de execução do Apêndice E.

### Os três extratores de categoria

A saída do LLM é texto livre; um extrator a converte em categoria. **Qual
extrator se usa muda o resultado**, então os três estão implementados lado a
lado em `src/reavaliar_extracao.py`, e esse script reaplica os três às respostas
já salvas, sem reexecutar o modelo:

| Extrator | Como lê | Usado em |
|---|---|---|
| `extrator_v4` | Primeira linha; depois o texto inteiro, na ordem da lista de categorias | Rodadas de resposta direta |
| `extrator_ecot` | De baixo para cima, porque no Chain-of-Thought a categoria vem depois do raciocínio | Rodadas com CoT |
| `extrator_robusto` | Linha rotulada `Categoria:`, de baixo para cima; senão a primeira linha; senão a primeira ocorrência **por posição** no texto | Teste final e releitura da comparação v6 × v7 |

A diferença entre o robusto e os dois primeiros não é cosmética: os dois
primeiros devolvem a categoria que vier antes **na lista**, e o robusto devolve
a que vier antes **no texto**. Numa resposta com restrição negativa — "não é
CAT-DoS, é CAT-SCAN" — os dois primeiros devolveriam `CAT-DoS`.

O script grava `resumo_rodadas.csv` e `reavaliacao_divergencias.csv`, que lista
cada fluxo em que os três discordam, com a resposta do modelo ao lado.

---

## O que está aqui, e o que não está

O critério é simples: **entra o que sustenta um número da dissertação.**

Estão aqui o teste final, a análise de sensibilidade v8, as rodadas de ablação
que compõem a Tabela 5, os 200 alertas da comparação v6 × v7 da Seção 5.3.1, as
buscas em grade da Tabela 2, os prompts, os notebooks e os scripts.

Não estão aqui, de propósito:

- **O CIC-IDS2017 e as partições derivadas** — veja `dados/README.md`.
- **Os modelos treinados** (`.pkl`) e os checkpoints de execução — regeneráveis
  pelos notebooks.
- **As rodadas exploratórias de setembro (v1 a v4)** — não aparecem
  individualmente em nenhuma tabela. Elas alimentam o `resumo_rodadas.csv`, que
  está aqui, e estão disponíveis sob solicitação à autora.
- **As respostas brutas das rodadas de ablação** (os `resultados_*.json` das
  execuções de validação). Delas ficaram as métricas e as matrizes de confusão,
  que são o que a Tabela 5 e o Apêndice E reportam; o texto integral de cada
  resposta do modelo só foi versionado para o teste final e para a v8, que são
  os resultados que a dissertação relata fluxo por fluxo. As respostas brutas da
  validação estão disponíveis sob solicitação à autora.
- **Rodadas com outros modelos** — a avaliação de modelos mais recentes é
  indicada como trabalho futuro na Seção 4.6, e nenhuma delas sustenta
  resultado reportado.

---

## Estrutura

```
.
├── dados/                     instruções para obter o CIC-IDS2017 (nada versionado)
├── notebooks/                 estágios 1 a 3, na ordem de execução
├── src/
│   ├── estagio4_teste_final.py           o teste final (v6 e v8)
│   ├── estagio4_variante_cot_negativo.py a variante com Chain-of-Thought
│   ├── estagio4_rodadas_exploratorias.py as rodadas A–D e PHP do Apêndice E
│   ├── reavaliar_extracao.py             os três extratores e o resumo das rodadas
│   └── analises/                         scripts que sustentam números específicos
├── prompts/                   exemplos few-shot de cada versão do prompt
│   └── historico/             versões anteriores (v1 a v4)
├── resultados/
│   ├── v6_principal/          resultado congelado da dissertação
│   ├── v8_sensibilidade/      reexecução com justificativas revisadas
│   └── ablacao/               comparação entre versões de prompt
└── docs/                      taxonomia e decisões de projeto
```

---

### Um arquivo renomeado

O script do teste final está no repositório como `src/estagio4_teste_final.py`.
Na máquina da autora ele se chamava `E_cot_negativo_llm_extrator_robusto.py`,
nome herdado da variante de Chain-of-Thought de onde foi derivado. O
experimento que ele executa, porém, é o `F_v6_sem_cot`: resposta direta, **sem**
Chain-of-Thought. Foi renomeado aqui para não induzir a erro, e o nome de
origem fica registrado nesta linha.

Nenhum nome citado na dissertação foi alterado.

---

## Como reproduzir

### 1. Ambiente

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Ollama e o modelo

O Estágio 4 chama o Ollama em `http://localhost:11434`. Instale-o a partir de
[ollama.com](https://ollama.com) e baixe o modelo:

```bash
ollama pull llama3.1:8b
```

### 3. Os estágios, na ordem

| Estágio | O que faz | Executar |
|---|---|---|
| 1 | Limpeza e partição dos dados | `notebooks/01_...` e `notebooks/02_...` |
| 2a | Treina o Isolation Forest | `notebooks/03_...` |
| 2b | Treina o One-Class SVM | `notebooks/04_...` |
| 2c | Monta os pools de 300 alertas | `notebooks/05_...` |
| 3 | Serializa os fluxos em texto | `notebooks/06_...` |
| 4 | Triagem pelo LLM | `python src/estagio4_teste_final.py` |
| — | Reaplicar os extratores e resumir as rodadas | `python src/reavaliar_extracao.py` |

O último passo não chama o modelo: ele lê os `resultados_*.json` já gravados,
reaplica os três extratores e produz o `resumo_rodadas.csv`.

O Estágio 2 treina **apenas com fluxos benignos**: é detecção de classe única.
O limiar de decisão é calculado no treino, a partir de `contamination`
(Isolation Forest) e `nu` (One-Class SVM). A validação serve apenas para
escolher o valor desses parâmetros.

---

## Ambiente de referência

Os resultados da dissertação foram obtidos com:

| | |
|---|---|
| Modelo | Llama 3.1 8B, quantização Q4_K_M |
| Servidor | Ollama, execução local, sem chamada a serviço externo |
| `temperature` | 0 |
| `seed` | 42 |
| `num_predict` | 300 |
| `num_ctx` | 8192 |
| GPU | AMD Radeon RX 6750 XT |

Resultados com outro modelo, outra quantização ou outro hardware podem diferir.

---

## Conjunto de dados

Sharafaldin, I.; Lashkari, A. H.; Ghorbani, A. A. **Toward generating a new
intrusion detection dataset and intrusion traffic characterization.** In:
International Conference on Information Systems Security and Privacy (ICISSP),
2018. Disponível em: https://www.unb.ca/cic/datasets/ids-2017.html

O uso do CIC-IDS2017 segue os termos do Canadian Institute for Cybersecurity,
que exigem a citação acima.

---

## Como citar este trabalho

OLIVEIRA, Rayssa Mirelle Silva. **Detecção e triagem semântica automatizada de
anomalias em redes para SOCs: um estudo comparativo de algoritmos de classe
única com LLM local e taxonomia própria de categorização de anomalias de rede.**
Trabalho de Conclusão de Curso (Engenharia da Computação) — Universidade Federal
Rural de Pernambuco, Unidade Acadêmica de Belo Jardim, 2026.

---

## Licença

O código deste repositório está sob a licença MIT (`LICENSE`).
O conjunto de dados CIC-IDS2017 tem licença própria, do Canadian Institute for
Cybersecurity, e não é redistribuído aqui.
