# Taxonomia e gabarito determinístico

A taxonomia tem sete categorias, adaptadas das orientações funcionais da NIST
SP 800-61r3 ao domínio de tráfego de rede. O gabarito de cada alerta é obtido
por regra fixa a partir do rótulo original do CIC-IDS2017 — sem anotação manual
e sem julgamento caso a caso.

## O mapeamento

| Código | Descrição | Rótulos originais do CIC-IDS2017 |
|---|---|---|
| `CAT-DoS` | Negação de serviço: tráfego que visa esgotar recursos do servidor | DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, DDoS |
| `CAT-SCAN` | Reconhecimento de rede: varredura de portas ou serviços | PortScan |
| `CAT-BRUTE` | Força bruta de credenciais: tentativas repetidas de autenticação | FTP-Patator, SSH-Patator |
| `CAT-WEB` | Ataque a aplicação web: exploração de vulnerabilidade em serviço web | Web Attack – Brute Force, Web Attack – XSS, Web Attack – Sql Injection |
| `CAT-INTRUSION` | Intrusão ou exploração de vulnerabilidade | Infiltration, Heartbleed |
| `CAT-BOTNET` | Atividade de botnet: tráfego de host comprometido | Bot |
| `CAT-INDETERMINADO` | Sem evidência suficiente de ataque | `BENIGN` sinalizado como anômalo pelo detector (falso positivo) |

## As duas regras do gabarito

1. Fluxo com rótulo de ataque → a categoria do mapeamento acima.
2. Fluxo `BENIGN` que o detector marcou como anômalo → `CAT-INDETERMINADO`.

Fluxos `BENIGN` que o detector classificou corretamente como normais são
descartados na saída do Estágio 2 e nunca chegam à triagem semântica.

## Por que `CAT-INDETERMINADO` existe

Sem essa categoria, o LLM receberia um falso positivo do detector e seria
obrigado a escolher entre seis categorias de ataque — inventaria um ataque.
Com ela, há uma saída honesta.

Não é uma categoria residual: são 60 dos 300 alertas de cada pool, exatos 20%.

O gabarito dessa categoria tem natureza diferente das demais. As outras seis
descrevem o que o tráfego é; `CAT-INDETERMINADO` descreve o que o **detector
errou**. Por isso a dissertação reporta essa categoria também em separado.

## Limites conhecidos deste gabarito

- Ele herda os erros de rotulagem do CIC-IDS2017, documentados por Engelen,
  Timmerman e Lagerwerf (2021).
- Ele é uma convenção explícita, não uma verdade sobre a natureza do tráfego.
  Por isso a dissertação fala em **concordância com um gabarito determinístico**,
  e não em acerto.
- `CAT-BRUTE` tem 1 alerta no pool do Isolation Forest e 3 no do One-Class SVM,
  porque os detectores praticamente não detectam força bruta (recall de 0,00% e
  0,06%). Métricas macro que incluem essa categoria devem ser lidas com essa
  ressalva, e a dissertação reporta o F1 macro também sem ela.
