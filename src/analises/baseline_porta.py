#!/usr/bin/env python3
"""
baseline_porta.py — linhas de base triviais contra o resultado do LLM.

Responde a uma pergunta de validade: a concordância do LLM com o gabarito
acrescenta algo além do que a porta de destino já informa?

Compara três classificadores sobre os mesmos 300 alertas de cada pool:

  1. ACASO              — 1/7, o piso de sete categorias equiprováveis
  2. CLASSE MAJORITÁRIA — prever sempre a categoria mais frequente do pool
  3. REGRA DE PORTA     — 80 -> DoS, 444 -> INTRUSION, 8080 -> BOTNET,
                          443 -> INDETERMINADO, demais -> SCAN
  4. REGRA ÓTIMA        — a categoria majoritária de cada porta, ajustada
                          no próprio pool. Não é uma linha de base honesta
                          (olha o gabarito), mas é o TETO do que a porta
                          sozinha pode entregar.

Não chama o modelo: lê apenas os arquivos já gravados.

Uso:
    python3 baseline_porta.py
    python3 baseline_porta.py --resultados resultados/v8_sensibilidade
"""

import argparse
import collections
import json
import math
import re
import sys
from pathlib import Path

# F1 macro e MCC multiclasse em Python puro, para o script rodar em qualquer
# instalação, sem scikit-learn. As fórmulas são as declaradas na Tabela 6 do
# Capítulo 4 e conferem com as do sklearn até a 12a casa decimal.


def f1_macro(y, pred):
    """Média simples do F1 por classe, sobre as classes que aparecem no
    gabarito ou na previsão (mesmo critério do sklearn com average='macro')."""
    classes = sorted(set(y) | set(pred))
    total = 0.0
    for k in classes:
        tp = sum(1 for a, b in zip(y, pred) if a == k and b == k)
        fp = sum(1 for a, b in zip(y, pred) if a != k and b == k)
        fn = sum(1 for a, b in zip(y, pred) if a == k and b != k)
        den = 2 * tp + fp + fn
        total += (2 * tp / den) if den else 0.0
    return total / len(classes) if classes else 0.0


def mcc(y, pred):
    """Coeficiente de Correlação de Matthews multiclasse:
       (c*s - sum_k p_k*t_k) / sqrt((s^2 - sum_k p_k^2) * (s^2 - sum_k t_k^2))
       com c = acertos, s = total, p_k = vezes previstas, t_k = vezes reais."""
    s = len(y)
    c = sum(1 for a, b in zip(y, pred) if a == b)
    t = collections.Counter(y)
    p = collections.Counter(pred)
    classes = set(t) | set(p)
    num = c * s - sum(p[k] * t[k] for k in classes)
    d1 = s * s - sum(p[k] ** 2 for k in classes)
    d2 = s * s - sum(t[k] ** 2 for k in classes)
    den = math.sqrt(d1 * d2)
    return num / den if den else 0.0


# A regra fixa, com o mapeamento que o CIC-IDS2017 torna óbvio.
REGRA_PORTA = {
    "80":   "CAT-DoS",
    "444":  "CAT-INTRUSION",
    "8080": "CAT-BOTNET",
    "443":  "CAT-INDETERMINADO",
}
CATEGORIA_PADRAO = "CAT-SCAN"
N_CATEGORIAS = 7


def porta_do_texto(texto: str) -> str:
    """Lê a porta da linha 'Porta de destino: N' do fluxo serializado."""
    m = re.search(r"Porta de destino:\s*(\S+)", texto)
    return m.group(1) if m else "?"


def carregar(caminho_pool: Path, caminho_resultado: Path):
    """Junta o pool serializado com a saída do LLM, pelo identificador do fluxo."""
    pool = json.loads(caminho_pool.read_text(encoding="utf-8"))
    saida = {r["flow_id_interno"]: r
             for r in json.loads(caminho_resultado.read_text(encoding="utf-8"))}
    linhas = []
    for item in pool:
        r = saida.get(item["flow_id_interno"])
        if r is None:
            continue
        linhas.append({
            "porta":    porta_do_texto(item["texto_serializado"]),
            "gabarito": item["categoria_esperada_gabarito"],
            "llm":      r["categoria_prevista_llm"],
        })
    if len(linhas) != len(pool):
        print(f"  aviso: {len(pool) - len(linhas)} alertas do pool sem resultado correspondente")
    return linhas


def metricas(y, pred):
    ac = sum(1 for a, b in zip(y, pred) if a == b) / len(y)
    return ac, f1_macro(y, pred), mcc(y, pred)


def analisar(rotulo, linhas):
    y = [l["gabarito"] for l in linhas]
    n = len(y)

    maioria = collections.Counter(y).most_common(1)[0][0]
    preds = {
        "LLM":                 [l["llm"] for l in linhas],
        "Classe majoritária":  [maioria] * n,
        "Regra de porta":      [REGRA_PORTA.get(l["porta"], CATEGORIA_PADRAO) for l in linhas],
    }

    # teto do atalho: a maioria de cada porta, ajustada no próprio pool
    por_porta = collections.defaultdict(list)
    for l in linhas:
        por_porta[l["porta"]].append(l["gabarito"])
    melhor_por_porta = {p: collections.Counter(g).most_common(1)[0][0]
                        for p, g in por_porta.items()}
    preds["Regra ótima (teto)"] = [melhor_por_porta[l["porta"]] for l in linhas]

    print(f"\n{'=' * 72}\n{rotulo}  ({n} alertas, {len(por_porta)} portas distintas)\n{'=' * 72}")
    print(f"  {'':22} {'acertos':>9} {'acurácia':>10} {'F1 macro':>10} {'MCC':>8}")
    print(f"  {'Acaso (1/7)':22} {n / N_CATEGORIAS:>9.0f} {100 / N_CATEGORIAS:>9.1f}% {'—':>10} {'—':>8}")
    for nome, pred in preds.items():
        ac, f1, mcc = metricas(y, pred)
        print(f"  {nome:22} {sum(1 for a, b in zip(y, pred) if a == b):>9} "
              f"{100 * ac:>9.1f}% {f1:>10.3f} {mcc:>8.3f}")

    # categorias que cada abordagem nunca prevê
    print()
    for nome in ("LLM", "Regra de porta"):
        nunca = sorted(set(y) - set(preds[nome]))
        print(f"  categorias que '{nome}' nunca prevê: {nunca if nunca else 'nenhuma'}")

    # o teste decisivo: discriminação DENTRO de uma mesma porta
    print(f"\n  {'-' * 68}\n  DENTRO DE CADA PORTA — onde a regra de porta é estruturalmente cega\n  {'-' * 68}")
    print(f"  {'porta':>8} {'n':>5} {'classe majoritária':<22} {'maioria':>8} {'LLM':>6}")
    for porta, gabs in sorted(por_porta.items(), key=lambda x: -len(x[1])):
        if len(gabs) < 5:
            continue
        c = collections.Counter(gabs)
        maj, qt = c.most_common(1)[0]
        sub = [l for l in linhas if l["porta"] == porta]
        acertos = sum(1 for l in sub if l["llm"] == l["gabarito"])
        print(f"  {porta:>8} {len(gabs):>5} {maj:<22} {qt:>8} {acertos:>6}")
        # quanto o LLM recupera das classes minoritárias daquela porta
        minor = [l for l in sub if l["gabarito"] != maj]
        if minor:
            rec = sum(1 for l in minor if l["llm"] == l["gabarito"])
            det = collections.Counter(l["gabarito"] for l in minor)
            print(f"  {'':8} {'':5} minoritárias: {rec}/{len(minor)} recuperadas pelo LLM, "
                  f"0/{len(minor)} pela regra  ({', '.join(f'{k.replace(chr(67) + chr(65) + chr(84) + chr(45), '')}={v}' for k, v in det.most_common())})")


def procurar(raiz: Path, padrao: str):
    """Procura o arquivo em qualquer subpasta, para funcionar tanto na estrutura
    do repositório quanto nas pastas originais das execuções."""
    achados = [p for p in sorted(raiz.rglob(padrao)) if p.is_file()]
    # descarta cópias óbvias de backup
    achados = [p for p in achados
               if not any(x in p.parts for x in (".git", "__pycache__"))]
    # O controle sem a porta de destino (resultados/sem_porta) não serve de
    # entrada aqui: esta análise mede justamente o que a porta explica. Só
    # entra se for o único candidato, caso alguém aponte --resultados para lá.
    sem_controle = [p for p in achados if "sem_porta" not in str(p)]
    return sem_controle if sem_controle else achados


def escolher(achados, descricao):
    """Com mais de um candidato, pede a escolha em vez de adivinhar."""
    if not achados:
        return None
    if len(achados) == 1:
        return achados[0]
    print(f"\n  Mais de um arquivo serve como {descricao}:")
    for i, p in enumerate(achados, 1):
        print(f"    {i}. {p}")
    if not sys.stdin.isatty():
        print(f"  sem terminal interativo: usando o primeiro, {achados[0]}")
        return achados[0]
    while True:
        r = input("  Qual usar? (número, ou Enter para o primeiro) ").strip()
        if not r:
            return achados[0]
        if r.isdigit() and 1 <= int(r) <= len(achados):
            return achados[int(r) - 1]
        print("  número inválido")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--resultados", type=Path, default=None,
                    help="pasta com os prompts_final_300_*.json e os resultados_*.json")
    ap.add_argument("--raiz", type=Path, default=Path("."),
                    help="pasta a partir da qual procurar os arquivos em qualquer subpasta "
                         "(padrão: a pasta atual). Use quando os arquivos estiverem "
                         "espalhados, como nas pastas originais das execuções.")
    args = ap.parse_args()

    if args.resultados is not None:
        if not args.resultados.is_dir():
            sys.exit(f"não achei a pasta {args.resultados}")
        raiz = args.resultados
    else:
        raiz = args.raiz
        if not raiz.is_dir():
            sys.exit(f"não achei a pasta {raiz}")
    print(f"procurando a partir de: {raiz.resolve()}")

    for detector, rotulo in (("if", "ISOLATION FOREST"), ("svm", "ONE-CLASS SVM")):
        pool = escolher(procurar(raiz, f"prompts_final_300_{detector}*.json"),
                        f"pool do {detector}")
        res = escolher(procurar(raiz, f"resultados_prompts_final_300_{detector}_*.json"),
                       f"resultado do {detector}")
        if pool is None or res is None:
            faltou = "o pool" if pool is None else "o resultado"
            print(f"\n{rotulo}: não encontrei {faltou}. Rode de dentro da pasta certa "
                  f"ou aponte com --raiz.")
            continue
        print(f"\n  pool      : {pool}")
        print(f"  resultado : {res}")
        analisar(rotulo, carregar(pool, res))

    print(f"\n{'=' * 72}")
    print("COMO LER: se a regra de porta supera o LLM em acurácia, isso não encerra")
    print("a questão. Veja as duas últimas linhas de cada detector: a regra de porta")
    print("nunca prevê CAT-WEB, porque DoS e ataques web dividem a porta 80. O que o")
    print("LLM recupera das classes minoritárias de cada porta é o que ele acrescenta")
    print("além do atalho.")


if __name__ == "__main__":
    main()
