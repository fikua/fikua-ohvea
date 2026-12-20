// Legal texts of Fikua Ohvea: the landing page, the wallet, the demo, the
// issuer and the portals. The Catalan text prevails. What each site needs:
// fikua-docs docs/legal.md.
//
// The periods must be the ones the code keeps:
//   1 hour, 24 hours   services/issuer/internal/issuance/retention.go
//   10 hours           SSO session of the Keycloak realm ohvea
//   90 days            login events (fikua-platform-iac, tofu/keycloak/events.tf)
//   30 days            access and technical logs (tofu/openobserve/streams.tf)
//   31 days            database backups (scripts/backup-db.sh)
const DATE = '2026-12-20';

const mail = '<a href="mailto:hola@fikua.com">hola@fikua.com</a>';
const table = (head, rows) => `<div class="tbl"><table><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c, i) => (i ? `<td>${c}</td>` : `<th scope="row">${c}</th>`)).join('')}</tr>`).join('')}</tbody></table></div>`;

const COOKIES = [
  ['<code>__Host-ohvea-demo-pid-access</code>', 'demo', { ca: 'Mantenir la sessió de la demo. Va xifrada', es: 'Mantener la sesión de la demo. Va cifrada', en: 'Keep the session of the demo. It is encrypted' }, { ca: 'La sessió, 10 hores com a màxim', es: 'La sesión, 10 horas como máximo', en: 'The session, 10 hours at most' }],
  ['<code>__Host-ohvea-demo-pid-access-login</code>', 'demo', { ca: 'Acabar l\'entrada', es: 'Terminar la entrada', en: 'Finish the sign-in' }, { ca: '10 minuts', es: '10 minutos', en: '10 minutes' }],
  ['<code>AUTH_SESSION_ID</code>, <code>KC_*</code>, <code>KEYCLOAK_*</code>', 'auth.fikua.com', { ca: 'Entrar a la demo i mantenir la sessió', es: 'Entrar en la demo y mantener la sesión', en: 'Sign in to the demo and keep the session' }, { ca: 'La sessió, 10 hores com a màxim', es: 'La sesión, 10 horas como máximo', en: 'The session, 10 hours at most' }],
  ['<code>fikua_as_identified</code>', { ca: 'emissor', es: 'emisor', en: 'issuer' }, { ca: 'Tornar a la cartera després del formulari', es: 'Volver a la cartera después del formulario', en: 'Go back to the wallet after the form' }, { ca: '1 minut', es: '1 minuto', en: '1 minute' }],
  ['<code>ohvea-lang</code>, <code>ohvea-demo-lang</code>', { ca: 'cartera i demo', es: 'cartera y demo', en: 'wallet and demo' }, { ca: 'Recordar l\'idioma', es: 'Recordar el idioma', en: 'Remember the language' }, { ca: 'Fins que l\'esborres', es: 'Hasta que lo borras', en: 'Until you delete it' }],
  ['<code>fikua-wallet</code> (IndexedDB)', { ca: 'cartera', es: 'cartera', en: 'wallet' }, { ca: 'Les teves credencials, les seves claus i l\'historial', es: 'Tus credenciales, sus claves y el historial', en: 'Your credentials, their keys and the history' }, { ca: 'Fins que les esborres', es: 'Hasta que las borras', en: 'Until you delete them' }],
  ['<code>fikua_*</code>, <code>fikua-*</code>', { ca: 'cartera i portals', es: 'cartera y portales', en: 'wallet and portals' }, { ca: 'La passkey que fas servir, la sessió oberta i les preferències', es: 'La passkey que usas, la sesión abierta y las preferencias', en: 'The passkey you use, the open session and the preferences' }, { ca: 'La sessió, o fins que les esborres', es: 'La sesión, o hasta que las borras', en: 'The session, or until you delete them' }],
  ['<code>__cf_bm</code>', 'Cloudflare', { ca: 'Protegir el web de robots, quan cal', es: 'Proteger la web de robots, cuando hace falta', en: 'Protect the site from robots, when needed' }, { ca: '30 minuts', es: '30 minutos', en: '30 minutes' }],
];
const cookieTable = (lang, head) => table(head, COOKIES.map(row => row.map(c => (typeof c === 'string' ? c : c[lang]))));

const LICENSES = [
  ['Geist', 'SIL OFL 1.1', 'https://ohvea.fikua.com/assets/fonts/Geist-OFL.txt'],
  ['cbor-x, jose, qr-scanner, workbox', 'MIT', 'https://ohvea-wallet.fikua.com/licenses.txt'],
];
const licenseTable = (head, see) => table(head, LICENSES.map(([name, id, url]) => [name, id, `<a href="${url}">${see}</a>`]));

const LEGAL = {
  ca: {
    updated: `Última actualització: ${DATE}`,
    back: 'Torna a Fikua Ohvea',
    notice: ['Avís legal', 'https://fikua.com/ca/avis-legal/'],
    docs: {
      privacy: ['Privacitat', `
<p>Fikua Ohvea és un laboratori per provar la cartera europea d'identitat. <strong>Fes servir només dades inventades.</strong> Aquesta pàgina diu què passa amb el que hi escrius, i també què passa si hi poses dades teves.</p>
<h2>Qui n'és responsable</h2>
<p>Oriol Canadés Díez. Les seves dades són a l'<a href="https://fikua.com/ca/avis-legal/">avís legal</a>. Contacte: ${mail}.</p>
<h2>Quines dades es tracten</h2>
${table(['Dades', 'Per a què', 'Quant de temps'], [
    ['El que escrius al formulari de l\'emissor, o el que hi posa un operador', 'Crear la credencial de prova', '1 hora després d\'emetre-la. Si no s\'emet, 24 hores'],
    ['Referència de la credencial, sense cap dada teva', 'Poder-la revocar', 'Mentre el laboratori existeixi'],
    ['Les credencials', 'Que les puguis ensenyar', 'Només són al teu navegador. Les esborres tu'],
    ['El que comparteixes amb el verificador', 'Comprovar-ho i donar la resposta', 'Uns minuts, a la memòria del servei'],
    ['Nom, cognoms i data de naixement, quan entres a la demo', 'Ensenyar què rep un servei', 'Mentre dura la sessió, 10 hores com a màxim'],
    ['Un pseudònim, quan entres a la demo', 'Reconèixer la mateixa credencial', 'Fins que ens demanes que l\'esborrem, o buidem el laboratori'],
    ['Adreça IP, hora i navegador', 'Seguretat i errors', '30 dies. Les entrades a la demo, 90 dies'],
    ['Registre d\'auditoria, amb la IP i l\'usuari transformats en un codi', 'Investigar un incident', '5 anys'],
  ])}
<p>Una dada esborrada pot continuar fins a 31 dies en una còpia de seguretat. Després també desapareix.</p>
<h2>Per què ho podem fer</h2>
<p>Les dades del formulari i de la demo es tracten perquè has demanat fer la prova (art. 6.1.b del RGPD). Els registres tècnics i d'auditoria, pel nostre interès legítim a protegir el servei (art. 6.1.f).</p>
<h2>Qui més hi intervé</h2>
<ul>
<li><strong>OVH SAS</strong>: servidors, base de dades i còpies, a França.</li>
<li><strong>Cloudflare, Inc.</strong>: xarxa i protecció. Pot tractar l'adreça IP fora de la UE, amb el Marc de Privacitat de Dades UE-EUA i les clàusules contractuals tipus.</li>
<li><strong>Google Ireland Limited</strong>: els correus que ens envies.</li>
</ul>
<p>No venem ni cedim dades. No hi ha analítica, publicitat ni seguiment. No fem servir les teves dades per entrenar cap model.</p>
<h2>Els teus drets</h2>
<p>Pots demanar accés, rectificació, supressió, limitació, oposició i portabilitat a ${mail}. Responem en un mes com a màxim. Com que no comprovem qui ets, potser et demanarem la referència de la credencial. També pots reclamar a l'<a href="https://www.aepd.es">Agència Espanyola de Protecció de Dades</a>.</p>`],
      terms: ['Condicions d\'ús', `
<p>En fer servir la cartera, la demo o qualsevol altra part de Fikua Ohvea, acceptes aquestes condicions.</p>
<h2>Tot és de prova</h2>
<ul>
<li>Totes les credencials, els certificats, les signatures i les llistes són de prova. <strong>No tenen cap valor legal</strong> i no identifiquen ningú.</li>
<li>Les entitats són fictícies. Fikua no és un prestador de serveis de confiança, ni un emissor oficial, ni un proveïdor de cartera certificat.</li>
<li>No facis servir el resultat d'una verificació per a cap decisió real.</li>
</ul>
<h2>Què et demanem</h2>
<ul>
<li>Només dades inventades. No hi posis les teves ni les d'una altra persona.</li>
<li>Has de ser major d'edat.</li>
<li>No intentis fer caure el servei ni entrar on no toca. Si trobes una vulnerabilitat, escriu a ${mail} abans de publicar-la.</li>
<li>No facis passar una credencial d'Ohvea per una de real.</li>
</ul>
<h2>Què no et podem prometre</h2>
<p>El laboratori es dona tal com és, gratuïtament i sense garanties. Pot fallar, canviar o aturar-se, i ho podem esborrar tot en qualsevol moment. En la mesura que ho permet la llei, no responem dels danys que en surtin.</p>
<h2>El codi</h2>
<p>El codi és públic i es regeix per la <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">llicència Apache 2.0</a>.</p>
<h2>Llei aplicable</h2>
<p>La llei espanyola. Si ets consumidor, conserves els drets del lloc on vius.</p>`],
      cookies: ['Galetes i dades desades', `
<p>Fikua Ohvea només desa al navegador el que necessita per funcionar o el que tries tu. Per això no hi ha cap bàner. La portada, <code>ohvea.fikua.com</code>, no desa res.</p>
${cookieTable('ca', ['Nom', 'On', 'Per a què', 'Quant de temps'])}
<p>Pots esborrar-ho tot des de la configuració del navegador. Si ho fas, perds les credencials de la cartera, perquè no n'hi ha cap altra còpia.</p>`],
      licenses: ['Llicències de tercers', `
<p>Les webs d'Ohvea fan servir aquests components. El codi d'Ohvea té la <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">llicència Apache 2.0</a>.</p>
${licenseTable(['Component', 'Llicència', 'Text'], 'Text complet')}
<p>Les llibreries dels serveis són als fitxers <code>go.mod</code> i <code>package.json</code> del <a href="https://github.com/fikua/fikua-ohvea">repositori</a>.</p>`],
    },
  },
  es: {
    updated: `Última actualización: ${DATE}. Prevalece la versión en catalán.`,
    back: 'Volver a Fikua Ohvea',
    notice: ['Aviso legal', 'https://fikua.com/es/aviso-legal/'],
    docs: {
      privacy: ['Privacidad', `
<p>Fikua Ohvea es un laboratorio para probar la cartera europea de identidad. <strong>Usa solo datos inventados.</strong> Esta página dice qué pasa con lo que escribes, y también qué pasa si pones datos tuyos.</p>
<h2>Quién es el responsable</h2>
<p>Oriol Canadés Díez. Sus datos están en el <a href="https://fikua.com/es/aviso-legal/">aviso legal</a>. Contacto: ${mail}.</p>
<h2>Qué datos se tratan</h2>
${table(['Datos', 'Para qué', 'Cuánto tiempo'], [
    ['Lo que escribes en el formulario del emisor, o lo que pone un operador', 'Crear la credencial de prueba', '1 hora después de emitirla. Si no se emite, 24 horas'],
    ['Referencia de la credencial, sin ningún dato tuyo', 'Poder revocarla', 'Mientras exista el laboratorio'],
    ['Las credenciales', 'Que las puedas enseñar', 'Solo están en tu navegador. Las borras tú'],
    ['Lo que compartes con el verificador', 'Comprobarlo y dar la respuesta', 'Unos minutos, en la memoria del servicio'],
    ['Nombre, apellidos y fecha de nacimiento, cuando entras en la demo', 'Enseñar qué recibe un servicio', 'Mientras dura la sesión, 10 horas como máximo'],
    ['Un seudónimo, cuando entras en la demo', 'Reconocer la misma credencial', 'Hasta que nos pides que lo borremos, o vaciamos el laboratorio'],
    ['Dirección IP, hora y navegador', 'Seguridad y errores', '30 días. Las entradas en la demo, 90 días'],
    ['Registro de auditoría, con la IP y el usuario transformados en un código', 'Investigar un incidente', '5 años'],
  ])}
<p>Un dato borrado puede seguir hasta 31 días en una copia de seguridad. Después también desaparece.</p>
<h2>Por qué podemos hacerlo</h2>
<p>Los datos del formulario y de la demo se tratan porque has pedido hacer la prueba (art. 6.1.b del RGPD). Los registros técnicos y de auditoría, por nuestro interés legítimo en proteger el servicio (art. 6.1.f).</p>
<h2>Quién más interviene</h2>
<ul>
<li><strong>OVH SAS</strong>: servidores, base de datos y copias, en Francia.</li>
<li><strong>Cloudflare, Inc.</strong>: red y protección. Puede tratar la dirección IP fuera de la UE, con el Marco de Privacidad de Datos UE-EE. UU. y las cláusulas contractuales tipo.</li>
<li><strong>Google Ireland Limited</strong>: los correos que nos envías.</li>
</ul>
<p>No vendemos ni cedemos datos. No hay analítica, publicidad ni seguimiento. No usamos tus datos para entrenar ningún modelo.</p>
<h2>Tus derechos</h2>
<p>Puedes pedir acceso, rectificación, supresión, limitación, oposición y portabilidad en ${mail}. Respondemos en un mes como máximo. Como no comprobamos quién eres, quizá te pediremos la referencia de la credencial. También puedes reclamar ante la <a href="https://www.aepd.es">Agencia Española de Protección de Datos</a>.</p>`],
      terms: ['Condiciones de uso', `
<p>Al usar la cartera, la demo o cualquier otra parte de Fikua Ohvea, aceptas estas condiciones.</p>
<h2>Todo es de prueba</h2>
<ul>
<li>Todas las credenciales, los certificados, las firmas y las listas son de prueba. <strong>No tienen ningún valor legal</strong> y no identifican a nadie.</li>
<li>Las entidades son ficticias. Fikua no es un prestador de servicios de confianza, ni un emisor oficial, ni un proveedor de cartera certificado.</li>
<li>No uses el resultado de una verificación para ninguna decisión real.</li>
</ul>
<h2>Qué te pedimos</h2>
<ul>
<li>Solo datos inventados. No pongas los tuyos ni los de otra persona.</li>
<li>Tienes que ser mayor de edad.</li>
<li>No intentes tumbar el servicio ni entrar donde no toca. Si encuentras una vulnerabilidad, escribe a ${mail} antes de publicarla.</li>
<li>No hagas pasar una credencial de Ohvea por una real.</li>
</ul>
<h2>Qué no te podemos prometer</h2>
<p>El laboratorio se ofrece tal como es, gratis y sin garantías. Puede fallar, cambiar o pararse, y podemos borrarlo todo en cualquier momento. En la medida en que lo permite la ley, no respondemos de los daños que cause.</p>
<h2>El código</h2>
<p>El código es público y se rige por la <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">licencia Apache 2.0</a>.</p>
<h2>Ley aplicable</h2>
<p>La ley española. Si eres consumidor, conservas los derechos del lugar donde vives.</p>`],
      cookies: ['Cookies y datos guardados', `
<p>Fikua Ohvea solo guarda en el navegador lo que necesita para funcionar o lo que eliges tú. Por eso no hay ningún banner. La portada, <code>ohvea.fikua.com</code>, no guarda nada.</p>
${cookieTable('es', ['Nombre', 'Dónde', 'Para qué', 'Cuánto tiempo'])}
<p>Puedes borrarlo todo desde la configuración del navegador. Si lo haces, pierdes las credenciales de la cartera, porque no hay otra copia.</p>`],
      licenses: ['Licencias de terceros', `
<p>Las webs de Ohvea usan estos componentes. El código de Ohvea tiene la <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">licencia Apache 2.0</a>.</p>
${licenseTable(['Componente', 'Licencia', 'Texto'], 'Texto completo')}
<p>Las librerías de los servicios están en los ficheros <code>go.mod</code> y <code>package.json</code> del <a href="https://github.com/fikua/fikua-ohvea">repositorio</a>.</p>`],
    },
  },
  en: {
    updated: `Last update: ${DATE}. The Catalan version prevails.`,
    back: 'Back to Fikua Ohvea',
    notice: ['Legal notice', 'https://fikua.com/en/legal-notice/'],
    docs: {
      privacy: ['Privacy', `
<p>Fikua Ohvea is a lab to try the European identity wallet. <strong>Use invented data only.</strong> This page says what happens to what you write, and also what happens if you enter your own data.</p>
<h2>Who is responsible</h2>
<p>Oriol Canadés Díez. The details are in the <a href="https://fikua.com/en/legal-notice/">legal notice</a>. Contact: ${mail}.</p>
<h2>Which data is processed</h2>
${table(['Data', 'What for', 'How long'], [
    ['What you write in the issuer\'s form, or what an operator enters', 'Make the test credential', '1 hour after it is issued. If it is not issued, 24 hours'],
    ['Reference of the credential, with none of your data', 'Be able to revoke it', 'As long as the lab exists'],
    ['The credentials', 'So that you can show them', 'They are only in your browser. You delete them'],
    ['What you share with the verifier', 'Check it and give the answer', 'Some minutes, in the memory of the service'],
    ['Given name, family name and birth date, when you sign in to the demo', 'Show what a service receives', 'While the session lasts, 10 hours at most'],
    ['A pseudonym, when you sign in to the demo', 'Recognise the same credential', 'Until you ask us to delete it, or we empty the lab'],
    ['IP address, time and browser', 'Security and errors', '30 days. Sign-ins to the demo, 90 days'],
    ['Audit record, with the IP address and the user turned into a code', 'Investigate an incident', '5 years'],
  ])}
<p>Deleted data can stay for up to 31 days in a backup. Then it goes too.</p>
<h2>Why we can do it</h2>
<p>The data of the form and of the demo is processed because you asked to make the test (GDPR art. 6.1.b). The technical and audit records, for our legitimate interest in protecting the service (art. 6.1.f).</p>
<h2>Who else takes part</h2>
<ul>
<li><strong>OVH SAS</strong>: servers, database and backups, in France.</li>
<li><strong>Cloudflare, Inc.</strong>: network and protection. It can process the IP address outside the EU, under the EU-US Data Privacy Framework and the standard contractual clauses.</li>
<li><strong>Google Ireland Limited</strong>: the e-mails you send us.</li>
</ul>
<p>We do not sell or give away data. There is no analytics, advertising or tracking. We do not use your data to train any model.</p>
<h2>Your rights</h2>
<p>You can ask for access, rectification, erasure, restriction, objection and portability at ${mail}. We answer within one month. We do not check who you are, so we may ask you for the reference of the credential. You can also complain to the <a href="https://www.aepd.es">Spanish Data Protection Agency</a>.</p>`],
      terms: ['Terms of use', `
<p>When you use the wallet, the demo or any other part of Fikua Ohvea, you accept these terms.</p>
<h2>Everything is a test</h2>
<ul>
<li>All the credentials, certificates, signatures and lists are tests. <strong>They have no legal value</strong> and identify nobody.</li>
<li>The entities are fictitious. Fikua is not a trust service provider, an official issuer or a certified wallet provider.</li>
<li>Do not use the result of a verification for any real decision.</li>
</ul>
<h2>What we ask of you</h2>
<ul>
<li>Invented data only. Do not enter your own data or another person's.</li>
<li>You must be an adult.</li>
<li>Do not try to bring the service down or to enter where you should not. If you find a vulnerability, write to ${mail} before you publish it.</li>
<li>Do not present an Ohvea credential as a real one.</li>
</ul>
<h2>What we cannot promise</h2>
<p>The lab is provided as it is, free and without warranty. It can fail, change or stop, and we can delete everything at any time. To the extent that the law allows, we are not liable for the damage it causes.</p>
<h2>The code</h2>
<p>The code is public, under the <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">Apache 2.0 licence</a>.</p>
<h2>Applicable law</h2>
<p>Spanish law. If you are a consumer, you keep the rights of the place where you live.</p>`],
      cookies: ['Cookies and stored data', `
<p>Fikua Ohvea stores in the browser only what it needs to work or what you choose. That is why there is no banner. The landing page, <code>ohvea.fikua.com</code>, stores nothing.</p>
${cookieTable('en', ['Name', 'Where', 'What for', 'How long'])}
<p>You can delete everything in the browser's settings. If you do, you lose the credentials of the wallet, because there is no other copy.</p>`],
      licenses: ['Third-party licences', `
<p>The Ohvea sites use these components. The code of Ohvea is under the <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">Apache 2.0 licence</a>.</p>
${licenseTable(['Component', 'Licence', 'Text'], 'Full text')}
<p>The libraries of the services are in the files <code>go.mod</code> and <code>package.json</code> of the <a href="https://github.com/fikua/fikua-ohvea">repository</a>.</p>`],
    },
  },
};

module.exports = { LEGAL };
