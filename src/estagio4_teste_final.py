"""
Estágio 4 (v4) — Triagem Semântica via LLM Local
TCC: Detecção e Triagem Semântica Automatizada de Anomalias em Redes para SOCs
Autora: Rayssa Mirelle Silva Oliveira

POR QUE UMA v4 (o que o piloto de 30/50 alertas mostrou na v3):
- A dica do PHP piorou o resultado: 0 erros corrigidos e 5 acertos estragados
  (acurácia 64% só com a rodada 1 -> 54% após PHP). A dica empurrava o modelo
  para CAT-SCAN (previu 11x, quando só 3 fluxos eram SCAN).
- O modelo copiava frases inteiras das justificativas do few-shot
  ("cabeçalhos incompletos", "canal de comando-e-controle"...).
- O few-shot tinha um só exemplo de DoS (lento) e um só de INDETERMINADO (DNS).

O QUE MUDOU NA v4:
- EXPERIMENTOS por preset (A/B/C/D), cada um mudando UMA coisa em relação ao
  anterior, para isolar o efeito de cada ajuste no mesmo conjunto de 30/50:
    A_baseline    : few-shot como na v3, sem PHP (1 rodada)     -> baseline limpo
    B_evidencias  : justificativas dos exemplos só com evidências numéricas
                    (sem a interpretação "isto é Botnet/C2..." que era copiada)
    C_definicoes  : B + definições de categoria com comportamento de fluxo
    D_php_v2      : C + PHP com dica conservadora (só muda se houver contradição)
    V3_php_v1     : reproduz a v3 (dica antiga), para comparação
- Few-shot aceita LISTA de exemplos por categoria (formato novo, gerado pelo
  notebook estagio3b) ou 1 exemplo por categoria (formato antigo).
- Métricas completas: acurácia, macro-F1, IC 95% (Wilson), matriz de confusão,
  desempenho da rodada 1 vs final (efeito real do PHP), % de respostas com
  justificativa. Também reporta o prefixo de 30 dentro do arquivo de 50.
- Cache de respostas (T=0 + seed fixa => resposta determinística): rodar D depois
  de C reaproveita as chamadas idênticas (rodada 1) e economiza ~metade do tempo.
- num_ctx explícito + diagnóstico do tamanho real do prompt (o few-shot deixa o
  prompt com ~2000 tokens, perto do padrão antigo de 2048 do Ollama).
- EXCLUIR_IDS_DE: para a avaliação final, remove os IDs usados no ajuste do prompt.

PRÉ-REQUISITOS: Ollama rodando (`ollama pull llama3.1:8b`), `pip install requests`,
e nesta pasta: o arquivo de prompts (Estágio 3 v2) e 'exemplos_few_shot.json'.
"""

import requests
import json
import time
import os
import re
import csv
import glob
import math
import hashlib
import datetime
from collections import defaultdict

# -----------------------------------------------------------------------
# CONFIGURAÇÃO
# -----------------------------------------------------------------------
OLLAMA_URL = "http://localhost:11434/api/generate"
MODELO = "llama3.1:8b"

PROMPTS_PATH = "prompts_final_300_if_exploratorio.json"
FEW_SHOT_PATH = "exemplos_few_shot_v6_svm.json"     # pode ser o antigo ou o gerado pelo estagio3b

# Para a AVALIAÇÃO FINAL: aponte para o arquivo usado no ajuste do prompt
# (ex.: "prompts_piloto_50.json") e esses fluxos serão removidos do conjunto.
EXCLUIR_IDS_DE = None

EXPERIMENTO = "F_v6_sem_cot"    # Mudamos para o nosso novo teste campeão

PRESETS = {
    "A_baseline":   {"fewshot_just": "original",      "definicoes": "original",     "php": "off"},
    "B_evidencias": {"fewshot_just": "so_evidencias", "definicoes": "original",     "php": "off"},
    "C_definicoes": {"fewshot_just": "so_evidencias", "definicoes": "enriquecidas", "php": "off"},
    "D_php_v2":     {"fewshot_just": "so_evidencias", "definicoes": "enriquecidas", "php": "v2"},
    "V3_php_v1":    {"fewshot_just": "original",      "definicoes": "original",     "php": "v1"},
    "A_php_v2":     {"fewshot_just": "original",      "definicoes": "original",     "php": "v2"},
    # NOVO PRESET COM CHAIN-OF-THOUGHT E LIMITES NEGATIVOS
    "E_cot_negativo": {"fewshot_just": "original",    "definicoes": "cot_negativo", "php": "off"},
    "F_v6_sem_cot": {"fewshot_just": "original",       "definicoes": "original",    "php": "off"},
}
# fewshot_just: "original" | "so_evidencias" (corta o texto antes de ' -- ') | "nenhuma"
# definicoes  : "original" (usa prompt_completo do Estágio 3) | "enriquecidas"
# php         : "off" (1 rodada) | "v1" (dica da v3) | "v2" (dica conservadora)

OUTPUT_DIR = "estagio4_EXPLORATORIO_if"

MAX_RODADAS_PHP = 3
TEMPERATURE = 0.0
SEED = 42
NUM_CTX = 8192          # prompt com few-shot tem ~2000 tokens; não deixe o padrão do Ollama truncar
NUM_PREDICT = 300       # respostas têm ~60 tokens; limita tempo se o modelo divagar
KEEP_ALIVE = "30m"      # mantém o modelo carregado entre chamadas

USAR_CACHE = True
DIAGNOSTICO_CONTEXTO = True
PREFIXOS_RELATORIO = [30]     # também reporta as métricas dos N primeiros itens do arquivo

CHECKPOINT_A_CADA = 10

CATEGORIAS_VALIDAS = [
    "CAT-DoS", "CAT-SCAN", "CAT-BRUTE", "CAT-WEB",
    "CAT-INTRUSION", "CAT-BOTNET", "CAT-INDETERMINADO",
]
ORDEM_EXIBICAO = ["CAT-DoS", "CAT-SCAN", "CAT-BRUTE", "CAT-WEB",
                  "CAT-INTRUSION", "CAT-BOTNET", "CAT-INDETERMINADO"]

# Definições enriquecidas (experimentos C e D). Descrevem COMPORTAMENTO de fluxo,
# sem citar rótulos do dataset. São hipóteses a validar no conjunto de ajuste.
TAXONOMIA_ENRIQUECIDA = {
    "CAT-DoS": "Negação de Serviço — esgotamento de recursos (flood ou ataque lento). Nota: Ataques cortados precocemente pelo detector podem parecer curtos; avalie o payload (bytes altos) para diferenciar de um simples SCAN.",
    "CAT-SCAN": "Reconhecimento de Rede — sondagem de portas: fluxos mínimos, com poucos pacotes e SEM troca de dados (tamanho médio de pacotes recebidos quase zero). Exclui fluxos que possuem payloads grandes (estes tendem a ser ataques DoS ou Web).",
    "CAT-BRUTE": "Força Bruta de Credenciais — tentativas repetidas de autenticação em portas de login (ex: 22, 21), frequentemente simétricas e com flags de erro (RST).",
    "CAT-WEB": "Ataque a Aplicação Web — exploração em serviço web (HTTP/HTTPS, porta 80/443), com troca de dados de aplicação e volumes assimétricos.",
    "CAT-INTRUSION": "Intrusão/Exploração — comunicação persistente após comprometimento, muitas vezes em portas atípicas (ex: 444).",
    "CAT-BOTNET": "Atividade de Botnet — beaconing automatizado em rajadas curtas e intensas em portas atípicas (ex: 8080). NÃO classifique tráfego simétrico de infraestrutura padrão (como HTTPS/443 curto ou DNS/53) como Botnet.",
    "CAT-INDETERMINADO": "Sem Evidência Suficiente — tráfego legítimo sem padrão malicioso. Inclui consultas pontuais curtas, sessões normais de HTTPS ou falhas de TCP sem volumetria anômala."
}


# -----------------------------------------------------------------------
# FEW-SHOT
# -----------------------------------------------------------------------
def _ajustar_justificativa(just, modo):
    if modo == "nenhuma":
        return None
    if modo == "so_evidencias":
        # todas as justificativas do Estágio 3 têm a forma "<evidência> -- <interpretação>";
        # ficar só com a evidência remove as frases-modelo que o LLM copiava
        return just.split(" -- ")[0].strip().rstrip(".") + "." if just else None
    return just  # "original"


def carregar_few_shot(caminho, modo_just):
    if not os.path.exists(caminho):
        raise FileNotFoundError(f"'{caminho}' não encontrado (gerado pelo Estágio 3 v2 / estagio3b).")
    with open(caminho, "r", encoding="utf-8") as f:
        exemplos = json.load(f)

    blocos = ["\n[EXEMPLOS DE REFERÊNCIA PARA APRENDIZADO]\n"]
    contador = 1
    for categoria in ORDEM_EXIBICAO:
        info = exemplos.get(categoria)
        lista = info if isinstance(info, list) else ([info] if info else [])
        if not lista:
            print(f"[AVISO] Nenhum exemplo de few-shot para {categoria}.")
            continue
        for ex in lista:
            just = ex.get("justificativa") or (
                "Características do fluxo consistentes com esta categoria "
                "(justificativa não preenchida manualmente no Estágio 3).")
            just = _ajustar_justificativa(just, modo_just)
            marca = " [EXEMPLO SINTÉTICO -- dado real insuficiente no dataset]" if ex.get("sintetico") else ""
            bloco = (f"Exemplo {contador}{marca}:\n"
                     f"Dados do fluxo: {ex['texto_serializado'].replace(chr(10), ' | ')}\n"
                     f"Classificação correta: {categoria}\n")
            if just:
                bloco += f"Justificativa: {just}\n"
            blocos.append(bloco)
            contador += 1
    blocos.append("---\n")
    return "\n".join(blocos)


# -----------------------------------------------------------------------
# PROMPT-BASE
# -----------------------------------------------------------------------
def montar_prompt_cot(texto_fluxo):
    """Novo prompt que força o Chain-of-Thought (raciocínio primeiro) e usa taxonomia blindada."""
    linhas = "\n".join(f"- {c}: {d}" for c, d in TAXONOMIA_ENRIQUECIDA.items())
    return (
        "[INSTRUÇÃO]\n"
        "Você é um analista de triagem de Nível 1 em um SOC. Classifique o fluxo de "
        "rede abaixo em EXATAMENTE UMA das categorias a seguir.\n"
        "Responda OBRIGATORIAMENTE no seguinte formato estrito de duas linhas:\n"
        "Análise: [Seu raciocínio avaliando a duração, volume, tamanho dos pacotes (payload) e porta]\n"
        "Categoria: [CÓDIGO DA CATEGORIA]\n\n"
        "Categorias disponíveis:\n"
        f"{linhas}\n\n"
        "[DADOS DO FLUXO ANÔMALO]\n"
        f"{texto_fluxo}\n\n"
        "[PERGUNTA]\n"
        "Com base apenas nas características acima, qual categoria melhor descreve este fluxo?"
    )

def montar_prompt_base(item, cfg):
    if cfg["definicoes"] == "enriquecidas":
        # Variante com definições enriquecidas, usada nos testes B e C
        return montar_prompt_enriquecido(item["texto_serializado"])
    elif cfg["definicoes"] == "cot_negativo":
        # Variante com Chain-of-Thought e restrições negativas
        return montar_prompt_cot(item["texto_serializado"])
    return item["prompt_completo"]


# -----------------------------------------------------------------------
# CHAMADA AO LLM (com cache determinístico)
# -----------------------------------------------------------------------
_CACHE = {}


def _chave_cache(prompt):
    return hashlib.sha256(f"{MODELO}|{TEMPERATURE}|{SEED}|{prompt}".encode("utf-8")).hexdigest()


def carregar_cache():
    """Reaproveita respostas de execuções v4 anteriores com a MESMA configuração
    (modelo, temperatura, seed, num_ctx, num_predict) e o MESMO prompt exato.
    Resultados da v3 não têm esses metadados e, de propósito, não entram."""
    cache = {}
    arquivos = (glob.glob(os.path.join(OUTPUT_DIR, "resultados_*.json")) +
                glob.glob(os.path.join(OUTPUT_DIR, "checkpoint_*.json")))
    for caminho in arquivos:
        try:
            with open(caminho, "r", encoding="utf-8") as f:
                dados = json.load(f)
        except (json.JSONDecodeError, OSError):
            continue
        lista = dados.get("resultados", []) if isinstance(dados, dict) else dados
        for r in lista:
            for h in r.get("historico_completo", []):
                if (h.get("modelo") == MODELO and h.get("temperature") == TEMPERATURE
                        and h.get("seed") == SEED and h.get("num_ctx") == NUM_CTX
                        and h.get("num_predict") == NUM_PREDICT):
                    cache[_chave_cache(h["prompt_enviado"])] = {
                        "texto": h["resposta"], "tempo": h["tempo_segundos"],
                        "prompt_eval_count": h.get("prompt_eval_count"),
                        "eval_count": h.get("eval_count"),
                        "done_reason": h.get("done_reason"),
                    }
    return cache


def _opcoes_ollama():
    return {"temperature": TEMPERATURE, "seed": SEED,
            "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT}


def chamar_llm(prompt_texto):
    if USAR_CACHE:
        c = _CACHE.get(_chave_cache(prompt_texto))
        if c is not None:
            return {**c, "do_cache": True}

    payload = {"model": MODELO, "prompt": prompt_texto, "stream": False,
               "keep_alive": KEEP_ALIVE, "options": _opcoes_ollama()}
    inicio = time.time()
    resposta = requests.post(OLLAMA_URL, json=payload, timeout=600)
    tempo = time.time() - inicio
    resposta.raise_for_status()
    dados = resposta.json()
    return {"texto": dados["response"].strip(), "tempo": tempo,
            "prompt_eval_count": dados.get("prompt_eval_count"),
            "eval_count": dados.get("eval_count"),
            "done_reason": dados.get("done_reason"), "do_cache": False}


def diagnosticar_contexto(prompt_texto):
    """Mede o tamanho REAL do prompt em tokens (1 chamada, gera 1 token)."""
    payload = {"model": MODELO, "prompt": prompt_texto, "stream": False,
               "keep_alive": KEEP_ALIVE,
               "options": {**_opcoes_ollama(), "num_predict": 1}}
    resposta = requests.post(OLLAMA_URL, json=payload, timeout=600)
    resposta.raise_for_status()
    n = resposta.json().get("prompt_eval_count")
    print(f"[DIAGNÓSTICO] Prompt real: {n} tokens (num_ctx configurado: {NUM_CTX}).")
    if n is not None and n >= NUM_CTX * 0.9:
        print("   [ALERTA] Prompt perto do limite de contexto -- aumente NUM_CTX.")
    if n is not None and n > 2048:
        print("   [NOTA] Passa de 2048 tokens. Se as execuções da v3 rodaram com o padrão antigo do "
              "Ollama (num_ctx=2048), o início do prompt pode ter sido truncado nelas. "
              "Confira com `ollama --version` e cite isso ao comparar v3 x v4.\n")
    else:
        print()


def _primeira_ocorrencia(trecho):
    achados = [c for c in CATEGORIAS_VALIDAS if c in trecho]
    return min(achados, key=lambda c: trecho.index(c)) if achados else None


def extrair_categoria(resposta_texto):
    """Extrator que respeita os dois formatos de resposta.
    1) Formato CoT: usa a ultima linha rotulada 'Categoria: ...'.
    2) Formato direto: a categoria vem na primeira linha (a justificativa pode citar outras
       categorias, ex.: 'Exclui-se CAT-SCAN', e isso nao deve ser lido como a resposta).
    3) Fallback: primeira ocorrencia, por posicao, no texto inteiro."""
    linhas = [l.strip() for l in resposta_texto.strip().split('\n') if l.strip()]
    if not linhas:
        return None
    for linha in reversed(linhas):
        if re.match(r"^\W*categoria\s*[:\-\u2013]", linha, re.I):
            cat = _primeira_ocorrencia(linha)
            if cat:
                return cat
    cat = _primeira_ocorrencia(linhas[0])
    if cat:
        return cat
    return _primeira_ocorrencia("\n".join(linhas))


# -----------------------------------------------------------------------
# DICAS DO PHP
# -----------------------------------------------------------------------
def gerar_dica_v1(resposta_anterior, categoria_anterior):
    """Dica da v3 (mantida só para reprodução/comparação)."""
    return (
        f"\n\n[DICA — REVISÃO]\n"
        f"Na tentativa anterior, você respondeu: \"{resposta_anterior}\" "
        f"(categoria extraída: {categoria_anterior}).\n"
        f"Revise novamente TODOS os dados do fluxo -- duração, portas, volumetria "
        f"bidirecional (Fwd/Bwd) e flags -- comparando com os exemplos de referência "
        f"acima. Se a categoria anterior realmente for a mais consistente com esses "
        f"dados, mantenha-a; caso contrário, corrija. "
        f"Responda obrigatoriamente na primeira linha apenas com o código da categoria "
        f"e uma justificativa de até 2 frases."
    )


def gerar_dica_v2(resposta_anterior, categoria_anterior):
    """Dica conservadora: não cita os exemplos (que viravam âncora para SCAN) e só
    autoriza mudar diante de contradição objetiva com os números do fluxo."""
    return (
        f"\n\n[REVISÃO]\n"
        f"Sua resposta anterior foi: \"{resposta_anterior}\" "
        f"(categoria: {categoria_anterior}).\n"
        f"Verifique se essa categoria é consistente com os dados numéricos do fluxo "
        f"(duração, porta, volume de pacotes nos dois sentidos, tamanho dos pacotes). "
        f"Só altere a categoria se encontrar uma contradição objetiva entre ela e esses "
        f"dados; caso contrário, repita a mesma categoria. "
        f"Responda na primeira linha apenas com o código da categoria e, em seguida, "
        f"uma justificativa de até 2 frases baseada nos números do fluxo."
    )


GERADORES_DICA = {"v1": gerar_dica_v1, "v2": gerar_dica_v2}


def rodar_php(prompt_base, few_shot_texto, cfg):
    prompt_com_few_shot = few_shot_texto + "\n[NOVO FLUXO PARA ANÁLISE]\n" + prompt_base
    max_rodadas = 1 if cfg["php"] == "off" else MAX_RODADAS_PHP
    gerar_dica = GERADORES_DICA.get(cfg["php"])

    historico = []
    tempo_total = 0.0
    prompt_atual = prompt_com_few_shot

    for rodada in range(1, max_rodadas + 1):
        r = chamar_llm(prompt_atual)
        tempo_total += r["tempo"]
        categoria = extrair_categoria(r["texto"])

        historico.append({
            "rodada": rodada,
            "prompt_enviado": prompt_atual,
            "resposta": r["texto"],
            "categoria_extraida": categoria,
            "tempo_segundos": round(r["tempo"], 2),
            "do_cache": r["do_cache"],
            "prompt_eval_count": r.get("prompt_eval_count"),
            "eval_count": r.get("eval_count"),
            "done_reason": r.get("done_reason"),
            "modelo": MODELO, "temperature": TEMPERATURE, "seed": SEED,
            "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT,
        })

        if len(historico) >= 2 and categoria == historico[-2]["categoria_extraida"]:
            break
        if rodada < max_rodadas:
            prompt_atual = prompt_com_few_shot + gerar_dica(r["texto"], categoria or "indefinida")

    return {
        "historico": historico,
        "categoria_final": historico[-1]["categoria_extraida"],
        "justificativa_final": historico[-1]["resposta"],
        "n_rodadas": len(historico),
        "tempo_total_segundos": round(tempo_total, 2),
    }


# -----------------------------------------------------------------------
# MÉTRICAS
# -----------------------------------------------------------------------
def intervalo_wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    centro = (p + z * z / (2 * n)) / den
    margem = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centro - margem), min(1.0, centro + margem))


def calcular_metricas(pares):
    """pares = [(esperado, previsto_ou_None)]. Macro-F1 = média do F1 das classes
    com pelo menos 1 fluxo no gabarito (classes só previstas não entram na média,
    mas seus falsos positivos penalizam a precisão das demais)."""
    n = len(pares)
    pares = [(e, p or "NENHUMA") for e, p in pares]
    acertos = sum(e == p for e, p in pares)
    por_classe = {}
    for c in CATEGORIAS_VALIDAS:
        suporte = sum(e == c for e, _ in pares)
        tp = sum(e == c and p == c for e, p in pares)
        fp = sum(e != c and p == c for e, p in pares)
        fn = suporte - tp
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / suporte if suporte else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        por_classe[c] = {"suporte": suporte, "tp": tp, "fp": fp, "fn": fn,
                         "precisao": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3)}
    com_suporte = [v["f1"] for v in por_classe.values() if v["suporte"] > 0]
    lo, hi = intervalo_wilson(acertos, n)
    colunas = CATEGORIAS_VALIDAS + ["NENHUMA"]
    matriz = {e: {p: 0 for p in colunas} for e in CATEGORIAS_VALIDAS}
    for e, p in pares:
        if e in matriz:
            matriz[e][p if p in colunas else "NENHUMA"] += 1
    return {"n": n, "acertos": acertos, "acuracia": round(acertos / n, 4) if n else 0.0,
            "ic95": [round(lo, 3), round(hi, 3)],
            "macro_f1": round(sum(com_suporte) / len(com_suporte), 4) if com_suporte else 0.0,
            "por_classe": por_classe, "matriz": matriz}


def _curto(c):
    return c.replace("CAT-", "")


def imprimir_matriz(matriz, titulo):
    colunas = CATEGORIAS_VALIDAS + ["NENHUMA"]
    print(f"\n{titulo} — linhas = gabarito, colunas = previsto")
    print(f"{'':<14}" + "".join(f"{_curto(c)[:8]:>9}" for c in colunas))
    for e in CATEGORIAS_VALIDAS:
        if sum(matriz[e].values()) == 0:
            continue
        print(f"{_curto(e):<14}" + "".join(f"{matriz[e][c]:>9}" for c in colunas))


def imprimir_bloco(metricas, titulo, detalhado=True):
    n, ac = metricas["n"], metricas["acertos"]
    lo, hi = metricas["ic95"]
    print(f"{titulo}: {ac}/{n} ({100*metricas['acuracia']:.1f}%, IC95% {100*lo:.0f}-{100*hi:.0f}%) "
          f"| macro-F1 {metricas['macro_f1']:.3f}")
    if detalhado:
        for c in CATEGORIAS_VALIDAS:
            v = metricas["por_classe"][c]
            if v["suporte"] or v["fp"]:
                print(f"    {c:<18} acertos {v['tp']}/{v['suporte']}  "
                      f"precisão {v['precisao']:.2f}  recall {v['recall']:.2f}  F1 {v['f1']:.2f}")


def pares_final(resultados):
    return [(r["categoria_esperada_gabarito"], r["categoria_prevista_llm"]) for r in resultados]


def pares_rodada1(resultados):
    return [(r["categoria_esperada_gabarito"], r["historico_completo"][0]["categoria_extraida"])
            for r in resultados]


def tem_justificativa(resposta):
    resto = resposta.strip().split("\n", 1)
    if len(resto) > 1 and len(resto[1].strip()) > 15:
        return True
    primeira = resto[0]
    return len(primeira.replace("CAT-", "")) > 40  # justificativa na mesma linha do código


# -----------------------------------------------------------------------
# CHECKPOINT
# -----------------------------------------------------------------------
def impressao_digital_config(cfg, few_shot_texto):
    base = json.dumps({"cfg": cfg, "modelo": MODELO, "temp": TEMPERATURE, "seed": SEED,
                       "num_ctx": NUM_CTX, "num_predict": NUM_PREDICT,
                       "max_rodadas": MAX_RODADAS_PHP, "few_shot": few_shot_texto,
                       "taxonomia": TAXONOMIA_ENRIQUECIDA if cfg["definicoes"] == "enriquecidas" else None},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:16]


def carregar_checkpoint(caminho, digital):
    if not os.path.exists(caminho):
        return [], set()
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            dados = json.load(f)
        if dados.get("config") != digital:
            print("[CHECKPOINT] Configuração diferente da que gerou o checkpoint -- ignorando "
                  "e iniciando do zero.\n")
            return [], set()
        res = dados["resultados"]
        print(f"[CHECKPOINT] {len(res)} fluxo(s) já processado(s). Retomando...\n")
        return res, {r["flow_id_interno"] for r in res}
    except (json.JSONDecodeError, KeyError, AttributeError) as e:
        print(f"[CHECKPOINT] Inválido ({e}). Iniciando do zero.\n")
        return [], set()


def salvar_checkpoint(caminho, digital, resultados):
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump({"config": digital, "resultados": resultados}, f, ensure_ascii=False, indent=2)


def gerar_exemplo_para_tcc(resultado, output_dir, nome_saida):
    linhas = ["EXEMPLO DE RODADA DE PROGRESSIVE-HINT PROMPTING (para Seção 3.4/4.6)", "=" * 70,
              f"Fluxo: flow_id_interno={resultado['flow_id_interno']} "
              f"(rótulo real: {resultado['label_verdadeiro']}, nunca revelado ao modelo)\n"]
    for h in resultado["historico_completo"]:
        linhas += [f"--- Rodada {h['rodada']} ({h['tempo_segundos']}s) ---",
                   f"Resposta do modelo: {h['resposta']}",
                   f"Categoria extraída: {h['categoria_extraida']}\n"]
    linhas += [f"Categoria final: {resultado['categoria_prevista_llm']}",
               f"Categoria esperada (gabarito): {resultado['categoria_esperada_gabarito']}",
               f"Número de rodadas até estabilizar: {resultado['n_rodadas_php']}",
               f"Tempo total (todas as rodadas): {resultado['tempo_total_segundos']}s"]
    caminho = os.path.join(output_dir, f"exemplo_php_para_tcc_{nome_saida}.txt")
    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas))
    print(f"Exemplo formatado para o TCC salvo em: {caminho}")


# -----------------------------------------------------------------------
# EXECUÇÃO PRINCIPAL
# -----------------------------------------------------------------------
def main():
    global _CACHE
    if EXPERIMENTO not in PRESETS:
        print(f"ERRO: EXPERIMENTO '{EXPERIMENTO}' inexistente. Opções: {list(PRESETS)}")
        return
    cfg = PRESETS[EXPERIMENTO]
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
    base_prompts = os.path.splitext(os.path.basename(PROMPTS_PATH))[0]
    nome_saida = f"resultados_{base_prompts}_{EXPERIMENTO}_{timestamp}"
    checkpoint_path = os.path.join(OUTPUT_DIR, f"checkpoint_{base_prompts}_{EXPERIMENTO}.json")

    if not os.path.exists(PROMPTS_PATH):
        print(f"ERRO: Arquivo '{PROMPTS_PATH}' não encontrado.")
        return
    few_shot_texto = carregar_few_shot(FEW_SHOT_PATH, cfg["fewshot_just"])

    with open(PROMPTS_PATH, "r", encoding="utf-8") as f:
        prompts_piloto = json.load(f)
    if EXCLUIR_IDS_DE:
        with open(EXCLUIR_IDS_DE, "r", encoding="utf-8") as f:
            excluir = {p["flow_id_interno"] for p in json.load(f)}
        antes = len(prompts_piloto)
        prompts_piloto = [p for p in prompts_piloto if p["flow_id_interno"] not in excluir]
        print(f"[EXCLUSÃO] {antes - len(prompts_piloto)} fluxo(s) de '{EXCLUIR_IDS_DE}' removido(s).")

    print(f"Experimento: {EXPERIMENTO} {cfg}")
    print(f"Carregados {len(prompts_piloto)} prompts de '{PROMPTS_PATH}'. Modelo: {MODELO}\n")

    if USAR_CACHE:
        _CACHE = carregar_cache()
        if _CACHE:
            print(f"[CACHE] {len(_CACHE)} resposta(s) de execuções v4 anteriores disponíveis "
                  f"(prompt idêntico + mesma configuração).\n")

    digital = impressao_digital_config(cfg, few_shot_texto)
    resultados, ids_ja = carregar_checkpoint(checkpoint_path, digital)
    pendentes = [p for p in prompts_piloto if p["flow_id_interno"] not in ids_ja]

    if pendentes and DIAGNOSTICO_CONTEXTO:
        try:
            prompt_diag = (few_shot_texto + "\n[NOVO FLUXO PARA ANÁLISE]\n" +
                           montar_prompt_base(pendentes[0], cfg))
            diagnosticar_contexto(prompt_diag)
        except requests.exceptions.RequestException as e:
            print(f"[ERRO] Ollama inacessível: {e}")
            return

    total = len(prompts_piloto)
    for i, item in enumerate(pendentes, start=len(resultados) + 1):
        print(f"[{i}/{total}] flow_id {item['flow_id_interno']} (rótulo real: {item['label_verdadeiro']})...")
        try:
            res = rodar_php(montar_prompt_base(item, cfg), few_shot_texto, cfg)
        except requests.exceptions.RequestException as e:
            print(f"\n[ERRO] Falha ao chamar o Ollama (flow_id {item['flow_id_interno']}): {e}")
            salvar_checkpoint(checkpoint_path, digital, resultados)
            print(f"[CHECKPOINT] Salvo em {checkpoint_path}. Rode de novo para retomar.\n")
            return

        esperado = item["categoria_esperada_gabarito"]
        previsto = res["categoria_final"]
        resultados.append({
            "flow_id_interno": item["flow_id_interno"],
            "label_verdadeiro": item["label_verdadeiro"],
            "categoria_esperada_gabarito": esperado,
            "categoria_prevista_llm": previsto,
            "acertou": previsto == esperado,
            "n_rodadas_php": res["n_rodadas"],
            "tempo_total_segundos": res["tempo_total_segundos"],
            "justificativa_final": res["justificativa_final"],
            "historico_completo": res["historico"],
        })
        usou_cache = " (cache)" if all(h["do_cache"] for h in res["historico"]) else ""
        print(f"    -> Esperado: {esperado:<18} | LLM: {previsto or '???':<18} | "
              f"{res['n_rodadas']} rodada(s) | {res['tempo_total_segundos']}s{usou_cache} | "
              f"{'OK' if previsto == esperado else 'DIVERGIU'}\n")

        if len(resultados) % CHECKPOINT_A_CADA == 0:
            salvar_checkpoint(checkpoint_path, digital, resultados)
            print(f"    [CHECKPOINT] {len(resultados)}/{total}\n")

    salvar_checkpoint(checkpoint_path, digital, resultados)
    if not resultados:
        return

    # ------------------------- RELATÓRIO -------------------------
    print("=" * 66)
    print(f"RESUMO — {EXPERIMENTO}")
    print("=" * 66)
    m_final = calcular_metricas(pares_final(resultados))
    m_r1 = calcular_metricas(pares_rodada1(resultados))
    imprimir_bloco(m_final, "FINAL (após todas as rodadas)")
    if cfg["php"] != "off":
        imprimir_bloco(m_r1, "Só rodada 1 (sem dica)", detalhado=False)
        corrigidos = sum(1 for r in resultados
                         if r["historico_completo"][0]["categoria_extraida"] != r["categoria_esperada_gabarito"]
                         and r["acertou"])
        estragados = sum(1 for r in resultados
                         if r["historico_completo"][0]["categoria_extraida"] == r["categoria_esperada_gabarito"]
                         and not r["acertou"])
        print(f"Efeito do PHP: {corrigidos} erro(s) corrigido(s), {estragados} acerto(s) estragado(s)")
    imprimir_matriz(m_final["matriz"], "Matriz de confusão (final)")

    for n in PREFIXOS_RELATORIO:
        if n < len(resultados):
            print()
            imprimir_bloco(calcular_metricas(pares_final(resultados[:n])),
                           f"[Prefixo dos {n} primeiros itens do arquivo]", detalhado=False)

    n_just = sum(tem_justificativa(r["justificativa_final"]) for r in resultados)
    tempo_est = sum(r["tempo_total_segundos"] for r in resultados)
    tempo_real = sum(h["tempo_segundos"] for r in resultados for h in r["historico_completo"]
                     if not h["do_cache"])
    print(f"\nRespostas com justificativa: {n_just}/{len(resultados)}")
    print(f"Tempo de inferência (todas as chamadas): {tempo_est:.0f}s "
          f"| efetivamente gasto nesta execução: {tempo_real:.0f}s "
          f"| médio por alerta: {tempo_est/len(resultados):.1f}s")
    n_trunc = sum(1 for r in resultados for h in r["historico_completo"] if h.get("done_reason") == "length")
    if n_trunc:
        print(f"[ALERTA] {n_trunc} resposta(s) cortadas por NUM_PREDICT -- aumente o limite.")

    divergencias = defaultdict(list)
    for r in resultados:
        if not r["acertou"]:
            divergencias[r["categoria_esperada_gabarito"]].append(
                (r["flow_id_interno"], r["categoria_prevista_llm"] or "NENHUMA"))
    if divergencias:
        print("\n--- DIVERGÊNCIAS ---")
        for esp, lst in divergencias.items():
            print(f"Gab. {esp}:")
            for fid, prev in lst:
                print(f"   - {fid} -> {prev}")

    # ------------------------- ARQUIVOS -------------------------
    with open(os.path.join(OUTPUT_DIR, f"{nome_saida}.json"), "w", encoding="utf-8") as f:
        json.dump(resultados, f, ensure_ascii=False, indent=2)

    campos = ["flow_id_interno", "label_verdadeiro", "categoria_esperada_gabarito",
              "categoria_prevista_llm", "acertou", "n_rodadas_php",
              "tempo_total_segundos", "justificativa_final"]
    with open(os.path.join(OUTPUT_DIR, f"{nome_saida}.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=campos)
        w.writeheader()
        for r in resultados:
            w.writerow({k: r[k] for k in campos})

    with open(os.path.join(OUTPUT_DIR, f"metricas_{nome_saida}.json"), "w", encoding="utf-8") as f:
        json.dump({"experimento": EXPERIMENTO, "config": cfg, "modelo": MODELO,
                   "temperature": TEMPERATURE, "seed": SEED, "num_ctx": NUM_CTX,
                   "prompts": PROMPTS_PATH, "few_shot": FEW_SHOT_PATH,
                   "excluidos_de": EXCLUIR_IDS_DE, "final": m_final, "rodada1": m_r1},
                  f, ensure_ascii=False, indent=2)

    with open(os.path.join(OUTPUT_DIR, f"matriz_confusao_{nome_saida}.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        cols = CATEGORIAS_VALIDAS + ["NENHUMA"]
        w.writerow(["gabarito\\previsto"] + cols)
        for e in CATEGORIAS_VALIDAS:
            w.writerow([e] + [m_final["matriz"][e][c] for c in cols])

    print(f"\nSalvos em {OUTPUT_DIR}/: {nome_saida}.json/.csv, metricas_..., matriz_confusao_...")

    if os.path.exists(checkpoint_path):
        # o checkpoint também serve de cache para outros experimentos; só é removido se o
        # resultado final já tiver sido gravado (que passa a ser a fonte do cache)
        os.remove(checkpoint_path)

    if cfg["php"] != "off":
        candidatos = [r for r in resultados if r.get("historico_completo")]
        if candidatos:
            gerar_exemplo_para_tcc(max(candidatos, key=lambda r: r["n_rodadas_php"]),
                                   OUTPUT_DIR, nome_saida)


if __name__ == "__main__":
    main()
