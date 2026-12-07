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
| Busca de hiperparâmetros do Isolation Forest | Tabela 2 e Tabela C.1 | `notebooks/03_estagio2a_isolation_forest.ipynb` — as 15 combinações estão nas células de saída gravadas no notebook |
| Busca de hiperparâmetros do One-Class SVM | Tabela 2 e Tabela C.1 | `notebooks/04_estagio2b_one_class_svm.ipynb` — as 6 combinações estão nas células de saída gravadas no notebook |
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
| Linhas de base triviais e regra de porta | Tabela 10 | `src/analises/baseline_porta.py` sobre `resultados/v6_principal/`; saída gravada em `resultados/baseline_porta/` |
| Discriminação dentro da porta 80 (33/57 e 32/36) | Seção 5.4.3 | mesma saída, bloco "DENTRO DE CADA PORTA" |
| **Controle sem a porta: 187/300 e 181/300** | **Tabela 11 e Seção 5.4.3** | **`resultados/sem_porta/`** |
| Preparação dos arquivos sem a porta de destino | Seção 5.4.3 | `src/analises/gerar_sem_porta.py` |
| Linha da v2 na ablação: 32/50 e 29/50 | Tabela 5 | `resultados/ablacao/v2_ablacao_if/` e `v2_ablacao_svm/` |
| As 22 execuções do protocolo final | Tabela E.1 | `resultados/ablacao/resumo_rodadas.csv` — veja a seção "Como as 50 linhas se dividem" |
| Inventário de todas as execuções gravadas | — | `src/analises/inventario_rodadas.py` |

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

Na coluna `arquivo` do `reavaliacao_divergencias.csv`, as linhas de outubro
registram a pasta de trabalho da autora no momento da execução; as seis linhas
das rodadas de dezembro usam o caminho desta árvore.

---

### Como as 50 linhas do `resumo_rodadas.csv` se dividem

O arquivo é o inventário de **todas** as execuções gravadas do Estágio 4, e por
isso é mais amplo do que esta árvore: ele inclui rodadas cujas respostas brutas
não foram versionadas (veja a seção seguinte). A divisão é esta:

| Grupo | Linhas | Onde aparece na dissertação |
|---|---|---|
| Rodadas exploratórias de setembro (v1 a v4 e v2_rica) | 21 | Apêndice E as cita em bloco, com acurácia de 42,0% a 70,0%; não entram na Tabela E.1 |
| Protocolo final de outubro | 23 | A Tabela E.1 lista 18 delas (linhas 3 a 20) |
| Análise de sensibilidade v8, de 4 de novembro | 2 | Seção 5.3.5 (213/300 e 190/300) |
| Rodadas de 3 de dezembro | 4 | Tabela E.1, linhas 1, 2, 21 e 22 |

As **cinco execuções de outubro que a Tabela E.1 não lista** são repetições ou
leituras superadas, e nenhuma delas acrescenta um resultado novo:

- `20261003_2143` repete `20261003_2136` (mesmo pool, mesmo prompt, 32/50 nas duas);
- `20261005_2152` e `20261005_2223` repetem `20261003_2326` (134/200 nas três);
- `20261003_2358` (147/200) e `20261003_2343` (133/200) são as **leituras
  originais** das execuções 15 e 16 da Tabela E.1, antes da releitura com o
  extrator robusto, que as levou a 149 e 134. A própria Fonte da Tabela E.1
  registra os dois valores anteriores.

A temperatura 0 e a semente 42 explicam as repetições idênticas: reexecutar a
mesma configuração devolve a mesma saída.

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
- **Duas rodadas de 300 alertas de 11 de outubro**, sobre um par de pools
  independentes (`prompts_final_300_if_exploratorio.json` e o equivalente do
  SVM), sorteados depois do congelamento do teste final e sem sobreposição
  alguma com os pools da dissertação. Elas não sustentam número nenhum do texto
  e, por isso, pelo critério acima, não entram aqui nem no
  `resumo_rodadas.csv`. Ficam registradas nesta linha para que o inventário não
  omita a existência delas, e estão disponíveis sob solicitação à autora.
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
│   ├── sem_porta/             controle com a porta de destino removida
│   │   ├── saida_if/          resultado do Isolation Forest (187/300)
│   │   └── saida_svm/         resultado do One-Class SVM (181/300)
│   ├── baseline_porta/        saída das linhas de base triviais (Tabelas 10 e 11)
│   └── ablacao/               comparação entre versões de prompt
│       ├── v2_ablacao_if/     linha da v2 na Tabela 5 (32/50)
│       └── v2_ablacao_svm/    linha da v2 na Tabela 5 (29/50)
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

### As quatro execuções posteriores ao congelamento

O teste final foi congelado em 5 de outubro de 2026. Quatro execuções registradas
aqui são posteriores a ele, e vale saber por que existem e o que não são:

| Pasta | O que é | Por que foi feita |
|---|---|---|
| `resultados/sem_porta/saida_if/` | 187/300 no Isolation Forest | controle com a porta de destino removida do alerta, dos fluxos de exemplo e das justificativas; delimita quanto da concordância vinha desse único campo (Seção 5.4.3) |
| `resultados/sem_porta/saida_svm/` | 181/300 no One-Class SVM | idem |
| `resultados/ablacao/v2_ablacao_if/` | 32/50 | publica o dado bruto por trás da linha da v2 na Tabela 5, sobre os mesmos 50 alertas das linhas da v6 e da v7 |
| `resultados/ablacao/v2_ablacao_svm/` | 29/50 | idem |

As duas primeiras são **controle**, não um segundo resultado a escolher: mudam um
único fator em relação ao teste final e servem para medir o efeito desse fator.
As duas últimas são **ablação na validação**, sobre as posições 51 a 100 do pool
de validação — não tocam o conjunto de teste.

O resultado principal da dissertação continua sendo o de 5 de outubro: 209/300 e
199/300, em `resultados/v6_principal/`.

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
