#!/usr/bin/env python3
"""
gerar_sem_porta.py — prepara a execução de controle sem a porta de destino.

Por que existe: a porta quase determina a categoria dentro dos pools, e uma
regra trivial baseada só nela supera o LLM em acurácia. Para separar o que a
concordância deve ao comportamento do fluxo do que ela deve a esse único
campo, é preciso repetir o teste com a porta removida.

Remover a porta só do alerta não basta. Oito das onze justificativas dos
exemplos few-shot raciocinam explicitamente pela porta ("porta atípica 444",
"porta alternativa 8080"), de modo que o atalho continuaria sendo ensinado.
Este script remove a porta nos três lugares:

  1. a linha "Porta de destino: N | Protocolo: P" do alerta, mantendo o protocolo
  2. a mesma linha em cada fluxo de exemplo do few-shot
  3. as menções à porta nas justificativas dos exemplos, por substituição
     textual declarada em REESCRITA (abaixo), e não automática

Tudo o mais permanece idêntico: mesmos 300 alertas, mesma taxonomia, mesmos
exemplos, mesma ordem. A execução passa a diferir do teste final em um único
fator.

Uso:
    python3 gerar_sem_porta.py
    python3 gerar_sem_porta.py --saida resultados/sem_porta

Depois, aponte o estagio4_teste_final.py para os arquivos gerados
(PROMPTS_PATH e FEW_SHOT_PATH) e execute normalmente.
"""

import argparse
import json
import re
import sys
from pathlib import Path

LINHA_PORTA = re.compile(r"^Porta de destino:\s*\S+\s*\|\s*(Protocolo:.*)$", re.M)

# Justificativas reescritas sem a menção à porta, preservando todas as demais
# evidências. A substituição é declarada aqui, e não inferida, para que a
# mudança seja auditável e reproduzível.
REESCRITA = {
    "Troca mínima de pacotes extremamente pequenos (6 bytes) em porta alta (10024). A ausência total de payload de aplicação é a assinatura de um SCAN, diferenciando-se de fluxos DoS ou WEB.":
        "Troca mínima de pacotes extremamente pequenos (6 bytes), sem payload de aplicação. A ausência total de conteúdo é a assinatura de um SCAN, diferenciando-se de fluxos DoS ou WEB.",

    "O alto volume de requisições concentrado na porta 80 com respostas de tamanho considerável (694 bytes) indica exploração de aplicação web. O volume descarta varredura simples.":
        "O alto volume de requisições com respostas de tamanho considerável (694 bytes) indica exploração de aplicação web: o servidor processa e devolve conteúdo. O volume descarta varredura simples.",

    "Fluxo persistente e discreto na porta atípica 444, com altíssima troca de pacotes minúsculos (6 bytes). O padrão indica canal de comando-e-controle após infiltração, muito distinto de tráfego legítimo.":
        "Fluxo persistente e discreto, com altíssima troca de pacotes minúsculos (6 bytes) sustentada por dois minutos. O padrão indica canal de comando e controle após infiltração, muito distinto de tráfego legítimo.",

    "Rajada curta e intensa (69 pacotes/s) em porta alternativa (8080). A presença de assimetria e a porta atípica distinguem este fluxo malicioso (beaconing) de uma simples consulta DNS ou telemetria benigna.":
        "Rajada curta e intensa (69 pacotes/s) com assimetria marcada entre os sentidos. O padrão de repetição distingue este fluxo malicioso (beaconing) de uma simples consulta de serviço ou telemetria benigna.",

    "Embora o fluxo seja extremamente curto (0.1s), a simetria de poucos pacotes em porta padrão de infraestrutura (443/HTTPS) indica apenas falha de conexão ou telemetria benigna. Não classifique tráfego padrão curto como BOTNET.":
        "Embora o fluxo seja extremamente curto (0.1s), a simetria de poucos pacotes e a ausência de repetição indicam apenas falha de conexão ou telemetria benigna. Não classifique tráfego padrão curto como BOTNET.",

    "Troca perfeitamente simétrica em porta de serviço padrão (53/DNS) sem qualquer repetição anômala. Falso positivo do modelo estatístico, trata-se de tráfego inofensivo.":
        "Troca perfeitamente simétrica, sem qualquer repetição anômala. Falso positivo do modelo estatístico, trata-se de tráfego inofensivo.",

    "Comportamento esperado para uma navegação web legítima (HTTPS na porta 443). O tamanho dos pacotes e a duração não configuram ataque Web nem Botnet.":
        "Comportamento esperado para uma navegação legítima. O tamanho dos pacotes e a duração não configuram ataque Web nem Botnet.",

    "O alto volume de pacotes em porta de autenticação administrativa (22/SSH) associado a flags de erro (RST) caracteriza repetição automatizada de login (Força Bruta).":
        "O alto volume de pacotes associado a flags de erro (RST) caracteriza repetição automatizada de tentativas de autenticação (Força Bruta).",
}

# \b nas duas pontas, senão "comportamento" e "portanto" disparam o alerta.
PADRAO_PORTA = re.compile(r"\bportas?\b|\b(?:80|443|444|8080|53|22|10024)\b", re.I)


def sem_porta(texto: str) -> str:
    """Remove a linha da porta, preservando o protocolo."""
    return LINHA_PORTA.sub(r"\1", texto)


def tratar_pool(origem: Path, destino: Path) -> int:
    itens = json.loads(origem.read_text(encoding="utf-8"))
    mexidos = 0
    for it in itens:
        antes = it["texto_serializado"]
        it["texto_serializado"] = sem_porta(antes)
        it["prompt_completo"] = sem_porta(it["prompt_completo"])
        if it["texto_serializado"] != antes:
            mexidos += 1
    destino.write_text(json.dumps(itens, ensure_ascii=False, indent=2), encoding="utf-8")
    return mexidos


def tratar_few_shot(origem: Path, destino: Path):
    d = json.loads(origem.read_text(encoding="utf-8"))
    fluxos = just = 0
    pendentes = []
    for categoria, lista in d.items():
        for e in lista:
            antes = e["texto_serializado"]
            e["texto_serializado"] = sem_porta(antes)
            if e["texto_serializado"] != antes:
                fluxos += 1
            j = e.get("justificativa", "")
            if j in REESCRITA:
                e["justificativa"] = REESCRITA[j]
                just += 1
            elif PADRAO_PORTA.search(j):
                pendentes.append((categoria, j))
    destino.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
    return fluxos, just, pendentes


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raiz", type=Path, default=Path("."),
                    help="pasta a partir da qual procurar os arquivos em qualquer "
                         "subpasta (padrão: a pasta atual)")
    ap.add_argument("--saida", type=Path, default=Path("resultados/sem_porta"))
    args = ap.parse_args()

    if not args.raiz.is_dir():
        sys.exit(f"não achei a pasta {args.raiz}")
    print(f"procurando a partir de: {args.raiz.resolve()}\n")

    def procurar(padrao):
        achados = [p for p in sorted(args.raiz.rglob(padrao))
                   if p.is_file() and "sem_porta" not in p.name
                   and not any(x in p.parts for x in (".git", "__pycache__"))]
        if len(achados) > 1:
            print(f"  aviso: {len(achados)} arquivos casam com {padrao}; "
                  f"usando {achados[0]}")
        return achados[0] if achados else None

    args.saida.mkdir(parents=True, exist_ok=True)
    algo = False

    for det in ("if", "svm"):
        origem = procurar(f"prompts_final_300_{det}.json")
        if origem is None:
            print(f"  não achei prompts_final_300_{det}.json")
            continue
        destino = args.saida / f"prompts_final_300_{det}_sem_porta.json"
        n = tratar_pool(origem, destino)
        print(f"  {origem}\n    -> {destino}  —  porta removida de {n} alertas")
        algo = True

        fs_origem = procurar(f"exemplos_few_shot_v6_{det}.json")
        if fs_origem is None:
            print(f"  não achei exemplos_few_shot_v6_{det}.json")
            continue
        fs_destino = args.saida / f"exemplos_few_shot_v6_{det}_sem_porta.json"
        fluxos, just, pendentes = tratar_few_shot(fs_origem, fs_destino)
        print(f"  {fs_destino}  —  porta removida de {fluxos} fluxos de exemplo "
              f"e de {just} justificativas")
        for cat, j in pendentes:
            print(f"      ATENÇÃO: justificativa de {cat} ainda cita porta e não está "
                  f"em REESCRITA:\n        {j[:110]}")

    if not algo:
        sys.exit("nada foi gerado; confira os caminhos com --pools e --prompts")

    print(f"""
Pronto. Para executar a rodada de controle:

  1. No estagio4_teste_final.py, aponte
       PROMPTS_PATH  = "{args.saida}/prompts_final_300_if_sem_porta.json"
       FEW_SHOT_PATH = "{args.saida}/exemplos_few_shot_v6_if_sem_porta.json"
     e mantenha todo o resto como no teste final (temperatura 0, semente 42,
     resposta direta, sem CoT e sem PHP).

  2. Execute, repita para o svm, e depois compare com o resultado original:
       python3 baseline_porta.py --resultados {args.saida}

Tempo estimado: cerca de 20 minutos por detector, a 4,07 s por alerta.""")


if __name__ == "__main__":
    main()
