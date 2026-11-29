# Códigos clínicos para vigilancia epidemiológica

SOS Gateway puede contar hechos clínicos para detectar tendencias, brotes,
epidemias y pandemias. Al certificar un documento, el profesional puede
solicitar una aportación estadística. El Gateway comprueba al profesional,
la atestación y la elegibilidad del código. A partir del recurso clínico
genera un evento aislado con el código, la jurisdicción, una fecha aproximada
y, si corresponde, datos demográficos generales o la especie.

Cada evento tiene un identificador aleatorio propio. Al almacén estadístico
llega el evento, sin informe, texto clínico, CID, identificador del sujeto
ni clave que permita enlazarlo con la historia clínica. Un código infrecuente
combinado con una zona pequeña y una fecha aún puede facilitar una
identificación indirecta. Antes de dar acceso a los resultados se comprueba
el riesgo del conjunto y, si hace falta, se agrupan fechas o zonas o se
suprimen recuentos pequeños. [Contrato técnico de estadísticas](PUBLIC_HEALTH_STATISTICS.md)

## Cuándo basta con respetar la oposición

La ausencia de oposición permite aportar en un régimen de exclusión
voluntaria cuando la organización ya tiene una base para tratar el dato
clínico de origen con esa finalidad y cumple las condiciones de ese régimen.
El uso o la entrega posterior de resultados efectivamente anónimos se
evalúa aparte. La atestación demuestra el origen clínico del dato.

El Gateway consulta las reglas del sujeto antes de registrar una
aportación profesional. Bloquea el evento si encuentra un `Consent`
vigente con decisión `deny`, finalidad `PUBHLTH`, acción
`PublicHealthStatistic/$report` y destinatario igual al proveedor del
índice o `*`. Guarda el documento clínico y comunica que la aportación
se omitió. La retirada para un gemelo digital tiene su propia finalidad
y alcance. [Ruta de certificación](../src/managers/CommunicationManager.ts)
· [Finalidad de salud pública en HL7](https://terminology.hl7.org/en/ValueSet-v3-ActReason.html)

El BFF conectado al Gateway muestra dos resultados. Confirma el guardado
clínico y distingue la aportación registrada, omitida, parcial o sin
confirmar. El resultado estadístico proviene de la respuesta del Gateway.

- **Unión Europea.** El EHDS recoge el derecho a oponerse al uso secundario
  dentro de su régimen. El acceso también está sujeto a un procedimiento
  y a sus condiciones. La aplicación para uso secundario empieza en marzo
  de 2029 para la mayoría de categorías y en 2031 para las restantes. Para
  una operación actual se comprueba la base aplicable en el RGPD y en el
  Estado miembro. [EHDS, arts. 67–71 y 105](https://eur-lex.europa.eu/eli/reg/2025/327/oj) · [Calendario de la Comisión Europea](https://health.ec.europa.eu/ehealth-digital-health-and-care/european-health-data-space-regulation-ehds_en)
- **Estados Unidos.** HIPAA permite a las entidades cubiertas desidentificar
  información sin autorización individual conforme a sus métodos. Si la
  desidentifica un encargado, su acuerdo debe permitirlo. Pueden aplicar
  otras leyes. [HHS, guía de desidentificación](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html) · [HHS, desidentificación por un encargado](https://www.hhs.gov/hipaa/for-professionals/faq/may-a-health-information-organization-de-identify-information/index.html)
- **Inglaterra y Gales.** Para que un investigador fuera del equipo
  asistencial acceda a datos identificables y confidenciales, se requiere
  consentimiento o una vía autorizada, como la sección 251. Si el equipo
  asistencial genera internamente estadísticas anónimas, la cuestión es
  qué base le permite procesar el original y qué información va a entregar.
  [HRA, consentimiento y confidencialidad](https://www.hra.nhs.uk/planning-and-improving-research/policies-standards-legislation/data-protection-and-information-governance/gdpr-guidance/what-law-says/consent-research/) · [ICO, anonimización](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-sharing/anonymisation/introduction-to-anonymisation/)
- **Australia.** Para las organizaciones sujetas a la ley federal, la
  excepción de uso o comunicación de información sanitaria identificable
  para estadísticas de salud pública requiere, entre otras condiciones,
  que resulte impracticable obtener el consentimiento y que se cumplan las
  directrices del artículo 95A. El silencio no satisface esas condiciones.
  [Privacy Act, sección 16B(3)](https://www.legislation.gov.au/C2004A03712/2026-06-04/2026-06-04/text/original/epub/OEBPS/document_1/document_1.html)
- **Sudáfrica.** Para datos personales sensibles, la POPIA contempla el
  consentimiento y excepciones. La vía estadística o de investigación
  exige garantías y que concurra una de sus condiciones, como que solicitar
  el consentimiento sea imposible o desproporcionado. [POPIA, secciones 6, 26 y 27](https://www.justice.gov.za/legislation/acts/2013-004.pdf)
- **Arabia Saudí.** Si se usa el consentimiento como base para tratar datos
  de salud identificables, debe ser explícito. La vía del artículo 27 para
  fines estadísticos sin consentimiento tiene condiciones y restricciones
  para los datos sensibles. [Autoridad saudí, tratamiento de datos de salud](https://dgp.sdaia.gov.sa/wps/portal/pdp/knowledgecenter/details/PDPLCP/%21ut/p/z1/04_Sj9CPykssy0xPLMnMz0vMAfIjo8ziPR1dzTwMgw2MDMOcTA3MjH39TE29jY0MQsz1w9EUhIZZAhUEGvl6OXoaGwQY60cRo98AB3A0IKTfi5ACoA-MinydfdP1owoSSzJ0M_PS8vUjAlwCfJwDgLZH4dVvYYyhANODYAV4fBCcWKRfkBsaUeWTFuyp66gIABC_KT0%21/dz/d5/L0lHSkovd0RNQU5rQUVnQSEhLzROVkUvZW4%21/)

Estos ejemplos identifican casos donde el consentimiento u otra
autorización debe cubrir el acceso al **original identificable**. Si una
organización recibe únicamente recuentos ya anónimos, la pregunta pasa a
ser si la anonimización fue efectiva y si existen otras restricciones
aplicables a esa entrega.

## Almacenamiento actual y opción para salud humana

| Entorno | Destino del evento estadístico |
| --- | --- |
| Demo | Colección del Gateway. En local usa el repositorio en memoria. |
| Red, animales | Canal Fabric de investigación de la jurisdicción y sector correspondientes. |
| Red, salud humana | Colección fuera de Fabric configurada en el Gateway. Para Unified Health Chain, se prevé que la opere Fundación UNID. La configuración efectiva del despliegue debe verificarse. |

El Gateway prepara y registra estos eventos. DataConv no participa en este
recorrido. El adaptador Fabric de estadísticas acepta actualmente aportes
animales. Una red de salud humana podría registrar **recuentos agregados
y efectivamente anónimos** si se necesita compartirlos entre operadores.
Ese cambio requeriría revisar qué pueden inferir los participantes al
cruzar datos de distintas publicaciones, porque las entradas quedan en el
historial de la red. [Configuración y rutas de almacenamiento](PUBLIC_HEALTH_STATISTICS.md#network-storage-by-sector)

## Gemelos digitales

El proveedor que aloja el índice puede actualizar un gemelo interno cuando
llegan nuevos datos y el uso correspondiente está autorizado. El gemelo es
longitudinal y seudonimizado. La aportación estadística funciona sin
crear, actualizar ni compartir un gemelo o inscribir al sujeto en un estudio.
[Contrato técnico de gemelos y estudios](PUBLIC_HEALTH_STATISTICS.md#document-evidence-and-secondary-use-authority)

### Importación de una organización mediante DataConv

Una clínica u otra organización puede importar una hoja de cálculo con un
identificador que ya utiliza, como un número de historia o de microchip. En
el flujo de investigación, el adaptador XLSX de DataConv acepta un UUID
preexistente o resuelve el identificador original mediante su almacén
confidencial de correspondencias. El UUID generado es aleatorio. El
almacén lo cifra y lo recupera en importaciones posteriores a partir de un
índice protegido por clave. El índice incluye el entorno, la jurisdicción,
el sector, el tenant y el sistema de origen. En el código revisado la
referencia al estudio no forma parte de esa clave. El mismo identificador
puede resolver al mismo UUID en importaciones a estudios distintos de ese
ámbito, aunque cada importación tenga autorización propia para su estudio.

### Aportación voluntaria desde CH Personal

El titular o controlador de la tarjeta decide con qué estudio comparte
datos. Fundación UNID puede recibir una proyección para un estudio
autorizado. Cada estudio requiere un seudónimo diferente. El circuito
personal parte del índice clínico de esa tarjeta y de su decisión para el
estudio.

El código actual ya proyecta datos de la tarjeta cuando se guarda una
decisión de uso secundario admitida. `digital-twin-research-projection.ts`
asigna un UUID aleatorio por sujeto y referencia de uso y guarda en el
Gateway un vínculo privado entre el hash del sujeto y ese UUID. El Gateway
puede resolver la correspondencia internamente. Este mecanismo es el
antecedente de la proyección desde la tarjeta. La resolución de los
identificadores de origen del Excel se ejecuta en DataConv.
[Registro de alias del Gateway](../src/utils/digital-twin-research-projection.ts)

### Derivación personal con custodia separada

El diseño solicitado separa el material de derivación. El BFF conserva un
valor aleatorio por tarjeta y estudio. El Gateway conserva el identificador
interno de la tarjeta y material criptográfico de su propia custodia. Un
protocolo verificable de evaluación ciega puede combinar ambas
contribuciones sin transferirlas en claro. El identificador del estudio
forma parte del contexto de derivación. Base58 sirve para representar los
bytes que se muestran y es independiente de la protección criptográfica.
El formato de intercambio actual valida `urn:uuid`. Cualquier cambio de
formato debe mantener accesibles las referencias ya emitidas para el estudio.
[RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html)

Si el Gateway recibe después el seudónimo asociado a la misma tarjeta,
podrá reconstruir esa correspondencia mediante los datos de la entrega.
Para que la sustracción de una sola base no revele la relación entre
tarjeta y seudónimo, ninguna de las dos debe persistir esa correspondencia
en claro, incluidos registros de entrega, cachés y trazas. La vista de
gemelos en CH Personal debe recuperarla en una sesión autorizada sin
convertirse en una tabla de correspondencias permanente del BFF. La
protección ante el control de un servidor activo requiere además
comprobar qué puede solicitar ese servidor con sus credenciales. La
derivación dividida, la entrega y el inventario requieren implementación
y pruebas propias.

DataConv podría incorporar un mecanismo de custodia separada para sus
importaciones. En ese caso la organización que conoce el identificador
de origen y el servicio de conversión tendrían sus propias funciones. Ese
diseño debe decidir en qué ámbito una nueva importación actualiza un
gemelo existente y preservar las referencias ya publicadas. La oposición
general a estadísticas y las decisiones de participación por estudio
siguen teniendo recorridos distintos.
