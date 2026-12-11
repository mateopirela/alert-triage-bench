# Resumen del proyecto: ¿sabe un modelo distinguir un ataque real de una falsa alarma?

Fecha: 2026-12-10. Repo: `mateopirela/alert-triage-bench`. Todo está en `main`.

## 1. De qué va esto

Las empresas reciben miles de alertas de seguridad al día y casi todas son falsas alarmas. Varias
compañías usan IA para revisarlas. Este proyecto mide dos cosas: qué tan bien decide un modelo si una
alerta viene de un ataque, y cuánto cuesta cada alerta. Compara modelos abiertos, que cualquiera puede
instalar, con modelos cerrados, con las mismas alertas y las mismas instrucciones.

La idea viene de un artículo de octubre de 2026
([arXiv:2610.10608](https://arxiv.org/abs/2610.10608)). Allí un modelo abierto de 9 mil millones de
parámetros, Qwen3.5 9B, quedó cerca de GPT-4.1 cuando ambos seguían un método de investigación fijo. No
encontré el código ni las alertas de ese artículo, así que aquí está todo publicado.

## 2. Los datos

[AIT Alert Data Set](https://zenodo.org/records/8263181), del Austrian Institute of Technology, licencia
CC BY 4.0: 2.655.821 alertas de ocho empresas simuladas, cada una atacada con el mismo guion (escanear,
entrar a un WordPress, romper una contraseña, volverse administrador, sacar archivos por DNS).

No se usaron los registros originales detrás de las alertas, porque su licencia no permite uso comercial.

## 3. Lo que salió mal al principio y cómo se arregló

| Problema | Solución |
|---|---|
| Las etiquetas originales son ventanas de tiempo. El robo de datos por DNS queda fuera de ellas en 203 de 204 alertas | Cada alerta se etiqueta por lo que dice, además de la hora |
| El atacante sale por la misma dirección IP que los empleados (la VPN) | La dirección sola no cuenta como prueba |
| Con solo mirar el número de la regla se acierta casi todo: F1 de 0,998 en las alertas completas | El examen usa reglas que se disparan tanto en ataques como en trabajo normal. Ahí ese truco baja a 0,40 |
| Un modelo (gpt-oss) pide las búsquedas en un formato propio y fallaba | Todos usan ahora las llamadas a herramientas de su proveedor |

## 4. El examen

304 alertas de siete empresas, 101 de ataques y 203 normales. Otras 99 alertas, de la octava empresa,
sirvieron para probar las instrucciones. Dos formas de preguntar:

- **Una pregunta:** el modelo ve la alerta y las que hubo alrededor.
- **Con búsqueda:** además puede buscar hasta 8 veces en todas las alertas de esa empresa.

## 5. Resultados

F1 resume los dos errores en un número: 1,0 es perfecto. Como referencia, una lista de siete palabras
clave, sin modelo, saca 0,57, y mirar solo el número de la regla, 0,40.

| Modelo | F1, una pregunta | Ataques sin ver | Falsas alarmas | Costo por 1.000 alertas | F1 con búsqueda | Costo con búsqueda |
|---|---|---|---|---|---|---|
| Claude Opus 5.5 | 0,94 | 11 % | <1 % | US$20,92 | 0,97 | US$47,57 |
| Claude Sonnet 5.5 | 0,92 | 8 % | 4 % | US$9,46 | 0,92 | US$14,91 |
| Claude Haiku 5.5 | 0,87 | 9 % | 9 % | US$0,63 | 0,85 | US$1,51 |
| gpt-oss-120b | 0,82 | 13 % | 13 % | US$0,65 | 0,86 | US$1,84 |
| DeepSeek V3.2 | 0,81 | 13 % | 13 % | US$2,08 | 0,85 | US$37,80 |
| gpt-oss-20b | 0,71 | 17 % | 25 % | US$0,36 | 0,74 | US$0,51 |
| Qwen3 32B | 0,67 | 15 % | 33 % | US$0,62 | 0,67 | US$1,41 |
| Ministral 3 8B | 0,61 | 17 % | 45 % | US$0,64 | 0,62 | US$2,50 |
| Nemotron Nano 9B v2 | 0,61 | 15 % | 47 % | US$0,37 | 0,61 | US$0,61 |

- Todos los modelos reconocen casi todos los escaneos, los comandos del atacante y los archivos robados.
  La diferencia está en las falsas alarmas.
- Los modelos abiertos pequeños no alcanzaron a los caros en este examen.
- Claude Haiku 5.5 y gpt-oss-120b cuestan lo mismo, unos 64 centavos por 1.000 alertas, y quedan cerca.
- Opus 5.5 se negó a responder 4 alertas por su filtro de seguridad, en el modo de una pregunta. Cuentan
  como errores.
- Buscar antes de decidir ayudó menos de lo esperado. Opus 5.5 subió de 0,94 a 0,97, sobre todo porque
  dejó de negarse, y cuesta el doble.

Todas las tablas están en [`results/tables.md`](../results/tables.md).

## 6. Limitaciones

- Son empresas simuladas y un solo tipo de ataque.
- Las etiquetas las hizo y las revisó la misma IA, Claude Opus 5.5, que además es uno de los modelos
  evaluados. Ningún analista de seguridad las ha revisado todavía. En [REVIEW.md](REVIEW.md) hay 20
  alertas sin respuesta para que una persona las juzgue.
- Un tercio de las alertas son ataques. En una empresa real son muchísimas menos.
- Los empleados simulados usan "HeadlessChrome". Opus 5.5 escribió en 27 de sus respuestas que el tráfico
  parecía simulado, una pista que no existe en una empresa real. Hay una tabla sin esas alertas.
- 13 ataques casi no dejan rastro en la alerta, y la mayoría de los modelos no los encuentra.
- Cada modelo se corrió una sola vez.
- Qwen3.5 9B, el del artículo, no está: el servicio que se usó no lo ofrece.

## 7. Cómo repetirlo

```bash
git clone https://github.com/mateopirela/alert-triage-bench.git
cd alert-triage-bench
make setup
make reproduce      # menos de un minuto, sin claves
```

Para probar con alertas propias:

```bash
python scripts/try_your_alerts.py mis_alertas.jsonl --base-url http://localhost:11434/v1 --model qwen3.5:9b
```

Con un modelo instalado en el mismo computador, las alertas no salen de ahí. El formato está en
[REPLICATION.md](REPLICATION.md#your-own-alerts).

## 8. Qué falta

1. Que un analista de seguridad revise las etiquetas.
2. Probarlo con alertas de empresas reales.
3. Añadir más modelos y repetir cada uno varias veces.
