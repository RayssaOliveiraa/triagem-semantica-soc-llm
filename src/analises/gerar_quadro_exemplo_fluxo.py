"""
Gerar o Quadro "de um fluxo real, do CSV ao prompt" para a Seção 3.3 do TCC
TCC: Detecção e Triagem Semântica Automatizada de Anomalias em Redes para SOCs

O QUE ISSO FAZ:
Pega UM flow_id específico (por padrão, 543369 -- Bot, já processado no seu
piloto de 50), busca a linha bruta dele em raw_reference.csv, gera o texto
serializado (mesma função do Estágio 3) e o prompt completo, e imprime tudo
já formatado, pronto para colar como Quadro/Figura no Word.

ONDE RODAR: no Colab, na mesma sessão/pasta onde está o raw_reference.csv
(ou baixe o raw_reference.csv para sua máquina e rode localmente).

Troque FLOW_ID_ALVO se quiser usar outro fluxo qualquer já processado.
"""

import pandas as pd
import os

# -----------------------------------------------------------------------
FLOW_ID_ALVO = 543369  # troque aqui se quiser outro exemplo

# Ajuste o caminho conforme onde você rodar isto (Colab ou local)
CAMINHO_RAW_REFERENCE = "/content/drive/MyDrive/tcc/data/processed/raw_reference.csv"
# Se rodar localmente, troque para algo como:
# CAMINHO_RAW_REFERENCE = "raw_reference.csv"


TAXONOMIA = {
    'CAT-DoS': 'Negação de Serviço — tráfego que visa esgotar recursos do servidor.',
    'CAT-SCAN': 'Reconhecimento de Rede — varredura de portas ou serviços.',
    'CAT-BRUTE': 'Força Bruta de Credenciais — tentativas repetidas de autenticação.',
    'CAT-WEB': 'Ataque a Aplicação Web — exploração de vulnerabilidade em serviço web.',
    'CAT-INTRUSION': 'Intrusão/Exploração de Vulnerabilidade — exploração de falha conhecida.',
    'CAT-BOTNET': 'Atividade de Botnet — tráfego característico de host comprometido.',
    'CAT-INDETERMINADO': 'Sem Evidência Suficiente de Ataque — características do fluxo não '
                          'se encaixam claramente em nenhum padrão malicioso conhecido.',
}


def inferir_protocolo(row):
    flags_tcp = ['FIN Flag Count', 'SYN Flag Count', 'RST Flag Count',
                 'PSH Flag Count', 'ACK Flag Count', 'URG Flag Count']
    soma_flags = sum(row.get(f, 0) for f in flags_tcp)
    return "TCP" if soma_flags > 0 else "não-TCP (provavelmente UDP)"


def serializar_fluxo(row):
    """Idêntica à função do Estágio 3 -- não altere sem atualizar lá também."""
    duracao_s = row['Flow Duration'] / 1_000_000
    protocolo = inferir_protocolo(row)
    fwd_pkts = int(row['Total Fwd Packets'])
    bwd_pkts = int(row['Total Backward Packets'])
    razao = f"1:{bwd_pkts / fwd_pkts:.0f}" if fwd_pkts > 0 else "indefinida (0 pacotes enviados)"
    return (
        f"Duração do fluxo: ~{duracao_s:.1f} segundos\n"
        f"Porta de destino: {int(row['Destination Port'])} | Protocolo: {protocolo}\n"
        f"Pacotes enviados pelo cliente (Fwd): {fwd_pkts}\n"
        f"Pacotes recebidos do servidor (Bwd): {bwd_pkts}\n"
        f"Taxa de pacotes recebidos: ~{row['Bwd Packets/s']:.0f} pacotes/s\n"
        f"Tamanho médio dos pacotes recebidos: {row['Bwd Packet Length Mean']:.0f} bytes\n"
        f"Flags observadas: SYN={int(row['SYN Flag Count'] > 0)}, "
        f"ACK={int(row['ACK Flag Count'] > 0)}, "
        f"FIN={int(row['FIN Flag Count'] > 0)}, "
        f"RST={int(row['RST Flag Count'] > 0)}\n"
        f"Razão de pacotes enviados/recebidos: {razao}"
    )


def montar_prompt(texto_fluxo):
    linhas_categorias = "\n".join(f"- {cat}: {desc}" for cat, desc in TAXONOMIA.items())
    return (
        "[INSTRUÇÃO]\n"
        "Você é um analista de triagem de Nível 1 em um SOC. Classifique o fluxo de "
        "rede abaixo em EXATAMENTE UMA das categorias a seguir. Responda apenas com "
        "o código da categoria e uma justificativa de até 2 frases.\n\n"
        "Categorias disponíveis:\n"
        f"{linhas_categorias}\n\n"
        "[DADOS DO FLUXO ANÔMALO]\n"
        f"{texto_fluxo}\n\n"
        "[PERGUNTA]\n"
        "Com base apenas nas características acima, qual categoria melhor descreve "
        "este fluxo?"
    )


def main():
    raw_reference = pd.read_csv(CAMINHO_RAW_REFERENCE)
    linha = raw_reference[raw_reference['flow_id_interno'] == FLOW_ID_ALVO]

    if linha.empty:
        print(f"ERRO: flow_id_interno={FLOW_ID_ALVO} não encontrado em '{CAMINHO_RAW_REFERENCE}'.")
        print("Confira se o caminho do arquivo está certo, ou troque FLOW_ID_ALVO "
              "para outro fluxo que você tenha certeza que existe (ex.: qualquer "
              "flow_id que apareceu no seu piloto de 50).")
        return

    row = linha.iloc[0]
    texto = serializar_fluxo(row)
    prompt = montar_prompt(texto)

    colunas_relevantes = ['flow_id_interno', 'Label', 'Destination Port', 'Flow Duration',
                           'Total Fwd Packets', 'Total Backward Packets', 'Bwd Packets/s',
                           'Bwd Packet Length Mean', 'SYN Flag Count', 'ACK Flag Count',
                           'FIN Flag Count', 'RST Flag Count']

    print("=" * 78)
    print(f"QUADRO — Exemplo real: do CSV bruto ao prompt (flow_id_interno={FLOW_ID_ALVO})")
    print("=" * 78)

    print("\n--- (1) DADO BRUTO, como está em raw_reference.csv ---\n")
    for col in colunas_relevantes:
        if col in row.index:
            print(f"  {col:<28} {row[col]}")

    print("\n--- (2) TEXTO SERIALIZADO (saída do Estágio 3) ---\n")
    print(texto)

    print("\n--- (3) PROMPT COMPLETO ENVIADO AO LLM (Estágio 4) ---\n")
    print(prompt)

    print(f"\n[Rótulo real deste fluxo, NUNCA incluído no prompt acima: {row['Label']}]")

    # Salva também em um .txt, pronto para copiar para o Word
    with open(f"quadro_exemplo_fluxo_{FLOW_ID_ALVO}.txt", "w", encoding="utf-8") as f:
        f.write(f"QUADRO — Exemplo real: do CSV bruto ao prompt (flow_id_interno={FLOW_ID_ALVO})\n\n")
        f.write("(1) Dado bruto (colunas selecionadas de raw_reference.csv):\n")
        for col in colunas_relevantes:
            if col in row.index:
                f.write(f"  {col}: {row[col]}\n")
        f.write(f"\n(2) Texto serializado (Estágio 3):\n{texto}\n")
        f.write(f"\n(3) Prompt completo (Estágio 4):\n{prompt}\n")
        f.write(f"\nRótulo real (nunca incluído no prompt): {row['Label']}\n")

    print(f"\n\nTambém salvo em: quadro_exemplo_fluxo_{FLOW_ID_ALVO}.txt")


if __name__ == "__main__":
    main()
