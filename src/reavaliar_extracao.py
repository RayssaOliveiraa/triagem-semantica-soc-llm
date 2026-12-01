"""
Reavalia e resume as rodadas JÁ SALVAS do Estágio 4, sem rodar o modelo de novo.

FAZ DUAS COISAS
1) Reaplica três extratores de categoria às respostas salvas e mede se a mudança de extrator
   entre estagio4_v4 (lê a 1ª linha) e E_cot_negativo (lê de baixo para cima) afetou os resultados.
2) Gera um resumo por rodada (acertos, F1 macro, tempo, efeito do PHP, few-shot e prompts usados)
   a partir dos próprios arquivos salvos, para preencher a tabela geral sem precisar dos logs.

USO (PowerShell, na pasta do projeto onde ficam as pastas de saída do Estágio 4):
    python reavaliar_extracao.py                  # procura em TODAS as subpastas
    python reavaliar_extracao.py pasta1 pasta2    # só nessas pastas (e subpastas)
    python reavaliar_extracao.py caminho\\resultados_X.json

Lê  resultados_*.json  e, ao lado de cada um, metricas_resultados_*.json (se existir).
Não altera nenhum arquivo. Grava na pasta atual:
    resumo_rodadas.csv            uma linha por rodada
    reavaliacao_divergencias.csv  fluxos em que os extratores discordam
"""
import csv
import json
import os
import re
import sys

CATEGORIAS_VALIDAS = ["CAT-DoS", "CAT-SCAN", "CAT-BRUTE", "CAT-WEB",
                      "CAT-INTRUSION", "CAT-BOTNET", "CAT-INDETERMINADO"]


# ------------------------------------------------------------------ extratores
def extrator_v4(texto):
    """Cópia do estagio4_v4: 1ª linha primeiro; depois o texto inteiro, na ordem da lista."""
    primeira = texto.strip().split("\n")[0]
    for cat in CATEGORIAS_VALIDAS:
        if cat in primeira:
            return cat
    for cat in CATEGORIAS_VALIDAS:
        if cat in texto:
            return cat
    return None


def extrator_ecot(texto):
    """Cópia do E_cot_negativo: de baixo para cima, sem fallback."""
    for linha in reversed(texto.strip().split("\n")):
        for cat in CATEGORIAS_VALIDAS:
            if cat in linha:
                return cat
    return None


def _primeira_ocorrencia(trecho):
    achados = [c for c in CATEGORIAS_VALIDAS if c in trecho]
    return min(achados, key=lambda c: trecho.index(c)) if achados else None


def extrator_robusto(texto):
    """Proposta: 1) linha rotulada 'Categoria: ...' (formato CoT); 2) 1ª linha (formato direto);
    3) primeira ocorrência, por posição, no texto inteiro."""
    linhas = [l.strip() for l in texto.strip().split("\n") if l.strip()]
    if not linhas:
        return None
    for l in reversed(linhas):
        if re.match(r"^\W*categoria\s*[:\-–]", l, re.I):
            cat = _primeira_ocorrencia(l)
            if cat:
                return cat
    cat = _primeira_ocorrencia(linhas[0])
    if cat:
        return cat
    return _primeira_ocorrencia("\n".join(linhas))


# ------------------------------------------------------------------ métricas (mesma fórmula do Estágio 4)
def macro_f1(pares):
    """Média do F1 (arredondado a 3 casas) das classes com suporte > 0; 'None' vira 'NENHUMA'."""
    pares = [(e, p or "NENHUMA") for e, p in pares]
    f1s = []
    for c in CATEGORIAS_VALIDAS:
        suporte = sum(e == c for e, _ in pares)
        tp = sum(e == c and p == c for e, p in pares)
        fp = sum(e != c and p == c for e, p in pares)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / suporte if suporte else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        if suporte > 0:
            f1s.append(round(f1, 3))
    return round(sum(f1s) / len(f1s), 4) if f1s else 0.0


# ------------------------------------------------------------------ leitura
def carregar(caminho):
    with open(caminho, encoding="utf-8") as f:
        itens = json.load(f)
    ok = (isinstance(itens, list) and itens and all(
        isinstance(i, dict) and "categoria_esperada_gabarito" in i and i.get("historico_completo") for i in itens))
    if not ok:
        raise ValueError("formato inesperado: esperava lista de itens com 'categoria_esperada_gabarito' e 'historico_completo'")
    return itens


def metricas_ao_lado(caminho):
    pasta, nome = os.path.split(caminho)
    cand = os.path.join(pasta, "metricas_" + nome)
    if os.path.exists(cand):
        try:
            with open(cand, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


def resumir(caminho, itens):
    met = metricas_ao_lado(caminho)
    n = len(itens)
    pares = [(i["categoria_esperada_gabarito"], i.get("categoria_prevista_llm")) for i in itens]
    acertos = sum(e == p for e, p in pares)
    r1 = [(i["categoria_esperada_gabarito"], i["historico_completo"][0].get("categoria_extraida")) for i in itens]
    acertos_r1 = sum(e == p for e, p in r1)
    tem_php = any(len(i["historico_completo"]) > 1 for i in itens)
    corrigidos = sum(1 for i in itens if i["historico_completo"][0].get("categoria_extraida") != i["categoria_esperada_gabarito"] and i.get("acertou"))
    estragados = sum(1 for i in itens if i["historico_completo"][0].get("categoria_extraida") == i["categoria_esperada_gabarito"] and not i.get("acertou"))
    hist = [h for i in itens for h in i["historico_completo"]]
    t_total = sum(i.get("tempo_total_segundos", 0) for i in itens)
    t_efetivo = sum(h.get("tempo_segundos", 0) for h in hist if not h.get("do_cache"))
    cortadas = sum(1 for h in hist if h.get("done_reason") == "length")
    primeira = hist[0]
    mf_met = (met.get("final") or {}).get("macro_f1")
    ts = re.search(r"_(\d{8}_\d{4})\.json$", os.path.basename(caminho))
    return {
        "pasta": os.path.basename(os.path.dirname(caminho)), "arquivo": os.path.basename(caminho),
        "data_hora": ts.group(1) if ts else "", "experimento": met.get("experimento", ""),
        "few_shot": met.get("few_shot", ""), "prompts": met.get("prompts", ""),
        "n": n, "acertos": acertos, "acuracia": round(acertos / n, 4),
        "macro_f1_metricas": mf_met if mf_met is not None else "", "macro_f1_recalculado": macro_f1(pares),
        "usa_php": "sim" if tem_php else "não",
        "acertos_so_rodada1": acertos_r1 if tem_php else "", "php_corrigidos": corrigidos if tem_php else "",
        "php_estragados": estragados if tem_php else "",
        "tempo_total_s": round(t_total), "tempo_medio_s": round(t_total / n, 2), "tempo_efetivo_s": round(t_efetivo),
        "respostas_cortadas": cortadas, "num_predict": primeira.get("num_predict", ""), "num_ctx": primeira.get("num_ctx", ""),
        "modelo": primeira.get("modelo", ""), "temperature": primeira.get("temperature", ""), "seed": primeira.get("seed", ""),
    }


def reavaliar_extracao(itens):
    ok = {"gravado": 0, "v4": 0, "ecot": 0, "robusto": 0}
    detalhes = []
    for it in itens:
        esperado = it["categoria_esperada_gabarito"]
        resposta_final = it["historico_completo"][-1]["resposta"]
        a, b, c = extrator_v4(resposta_final), extrator_ecot(resposta_final), extrator_robusto(resposta_final)
        ok["gravado"] += it.get("categoria_prevista_llm") == esperado
        ok["v4"] += a == esperado
        ok["ecot"] += b == esperado
        ok["robusto"] += c == esperado
        if len({a, b, c}) > 1:
            detalhes.append(dict(flow_id_interno=it.get("flow_id_interno"), esperado=esperado, gravado=it.get("categoria_prevista_llm"),
                                 v4=a, ecot=b, robusto=c, resposta=resposta_final.replace("\n", " | ")[:400]))
    return ok, detalhes


def achar_arquivos(alvos):
    achados = set()
    for alvo in alvos:
        if os.path.isfile(alvo):
            achados.add(alvo)
            continue
        for raiz, _, nomes in os.walk(alvo):
            for nome in nomes:
                if nome.startswith("resultados_") and nome.endswith(".json"):
                    achados.add(os.path.join(raiz, nome))
    return sorted(achados)


def main():
    alvos = sys.argv[1:] or ["."]
    for a in [a for a in alvos if not os.path.exists(a)]:
        print(f"[aviso] caminho não encontrado: {a}")
    arquivos = achar_arquivos([a for a in alvos if os.path.exists(a)])
    if not arquivos:
        print("Nenhum resultados_*.json encontrado. Rode na pasta do projeto ou passe o caminho das pastas de saída.")
        return
    print(f"{len(arquivos)} arquivo(s) encontrado(s).\n")
    resumos, divergencias, pulados = [], [], 0
    for f in arquivos:
        print(os.path.normpath(f))
        try:
            itens = carregar(f)
        except (ValueError, KeyError, IndexError, json.JSONDecodeError, OSError) as e:
            pulados += 1
            print(f"    [pulado: {e}]\n")
            continue
        r = resumir(f, itens)
        ok, det = reavaliar_extracao(itens)
        for d in det:
            d["arquivo"] = f
        resumos.append(r)
        divergencias += det
        mf = r["macro_f1_metricas"] if r["macro_f1_metricas"] != "" else r["macro_f1_recalculado"]
        php = f" | PHP: +{r['php_corrigidos']}/-{r['php_estragados']}" if r["usa_php"] == "sim" else ""
        print(f"    {r['experimento'] or '?'} | few-shot: {os.path.basename(r['few_shot']) or '?'} | {r['acertos']}/{r['n']} ({100*r['acuracia']:.1f}%) | "
              f"F1 {mf} | {r['tempo_medio_s']} s/alerta{php}")
        print(f"    acertos por extrator: gravado={ok['gravado']}  v4={ok['v4']}  ecot={ok['ecot']}  robusto={ok['robusto']}  |  "
              f"extratores discordam em {len(det)} fluxo(s)")
        for d in det[:2]:
            print(f"    ex.: fluxo {d['flow_id_interno']} | esperado {d['esperado']} | v4 {d['v4']} | ecot {d['ecot']} | robusto {d['robusto']}")
        print()
    print(f"Arquivos lidos: {len(resumos)} | pulados: {pulados} | fluxos em que os extratores discordam: {len(divergencias)}")
    if resumos:
        with open("resumo_rodadas.csv", "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(resumos[0].keys()))
            w.writeheader()
            w.writerows(resumos)
        print("Resumo por rodada gravado em resumo_rodadas.csv")
    if divergencias:
        campos = ["arquivo", "flow_id_interno", "esperado", "gravado", "v4", "ecot", "robusto", "resposta"]
        with open("reavaliacao_divergencias.csv", "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=campos)
            w.writeheader()
            w.writerows(divergencias)
        print("Detalhes das divergências gravados em reavaliacao_divergencias.csv")
    print("\nLeitura:")
    print(" - 'gravado' é o que o script da época salvou; deve bater com 'v4' (rodadas do v4) ou 'ecot' (rodadas do E_cot).")
    print(" - Se 'discordam' for 0 nas rodadas sem CoT, a mudança de extrator não afetou os resultados.")
    print(" - Se for > 0, compare 'v4', 'ecot' e 'robusto' e decida qual vale ANTES do teste final.")


if __name__ == "__main__":
    main()
