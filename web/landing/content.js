// Texts of ohvea.fikua.com. The facts come from fikua-docs/docs/ohvea: when a
// gap listed in `missing` closes, take it out here too.
const REPO = 'https://github.com/fikua/fikua-ohvea';
const TRUST = 'https://trust.fikua.com';
const EXPLORER = 'https://ohvea-explorer.fikua.com';
const a = (url, text) => `<a href="${url}">${text}</a>`;

// Modules of the OpenID Foundation's conformance suite, run of 2026-12-19
// (fikua-platform-assurance, E2E weekly): passed, to review, skipped, failed.
const CONFORMANCE = [
  [52, 4, 7, 0],
  [52, 4, 7, 0],
  [9, 4, 1, 0],
];

const TEXTS = {
  ca: {
    title: 'Fikua Ohvea: la cartera europea d\'identitat, en petit i sencera',
    description: 'Un laboratori de la cartera europea d\'identitat digital: emissor, cartera, verificador i llistes de confiança que funcionen. Sandbox, amb dades inventades.',
    skip: 'Vés al contingut principal',
    nav: { label: 'Seccions', what: 'Què és', how: 'Com funciona', trying: 'Prova-ho', state: 'En quin punt és' },
    demo: 'Obre la demo',
    hero: {
      title: 'La cartera europea d\'identitat, en petit i sencera',
      sub: 'Fikua Ohvea té totes les peces que calen perquè una persona rebi les seves dades d\'identitat, les guardi i n\'ensenyi només les que vol. Serveix per entendre com funciona, i per provar-ho.',
      note: 'Sandbox. Fes servir només dades inventades. Les entitats són fictícies i les credencials no tenen validesa legal.',
      wallet: 'Obre la cartera',
      alt: 'La cartera d\'Ohvea demana permís per compartir tres dades: cognoms, nom i data de naixement',
    },
    what: {
      title: 'Tres papers i la persona al mig',
      lead: 'Qui emet les dades i qui les demana no es parlen entre ells. La cartera és al mig, i la persona decideix.',
      roles: [
        ['Emissor', 'Dona credencials signades. Avui n\'hi ha dues: les dades d\'identitat (PID) i un padró de Barcelona de prova.'],
        ['Cartera', 'És una aplicació web. Guarda les credencials al navegador de la persona i només ensenya els camps que accepta.'],
        ['Verificador', 'Demana unes dades concretes i les comprova. També fa de pont: un web amb OpenID Connect pot acceptar la cartera.'],
      ],
      trustTitle: 'Les peces que hi posen la confiança',
      trust: [
        ['Proveïdor de cartera', 'Acredita davant l\'emissor que la cartera és autèntica.'],
        ['Registre d\'atestacions', 'Diu què és cada credencial: els camps, els formats i si es pot revocar.'],
        ['Llistes de confiança', 'Publiquen, signades, quines entitats són de fiar.'],
        ['Fikua Trust', `Emet els certificats i guarda les claus dels segells que signen. És ${a(`${TRUST}/ca/`, 'un altre projecte')}.`],
      ],
    },
    how: {
      title: 'Del formulari a la porta d\'un servei',
      lead: 'Aquest és el recorregut complet d\'una credencial.',
      steps: [
        '<strong>La cartera s\'acredita.</strong> El proveïdor de cartera signa que és autèntica.',
        '<strong>La persona demana el PID.</strong> Pot començar des de la cartera i escriure les dades, o acceptar una oferta que ha preparat un operador.',
        '<strong>L\'emissor el signa.</strong> Lliga la credencial a una clau de la cartera. Una còpia sense la clau no serveix.',
        '<strong>Un servei demana dades.</strong> El verificador envia una petició signada, per exemple: nom, cognoms i data de naixement.',
        '<strong>La persona accepta.</strong> La cartera envia només aquests camps, xifrats.',
        '<strong>El verificador ho comprova.</strong> Mira la signatura, si l\'emissor és a la llista de confiança, la clau, la caducitat i si la credencial està revocada.',
      ],
    },
    videos: {
      title: 'Com es fa servir',
      lead: 'Són gravacions d\'un entorn local, amb dades inventades. No tenen so i porten subtítols.',
      items: [['rebre', 'Rebre les dades d\'identitat'], ['entrar', 'Entrar a un servei amb la cartera'], ['revocar', 'Revocar una credencial']],
    },
    trying: {
      title: 'Prova-ho en cinc minuts',
      lead: 'Només cal un navegador. No escriguis dades reals: l\'emissor desa el que hi poses.',
      steps: [
        `Obre ${a('https://ohvea-wallet.fikua.com/?lang=ca', 'la cartera')} i crea una passkey.`,
        'Toca «Afegeix una credencial» i tria «EUDI PID» en format <code>dc+sd-jwt</code>.',
        'Escriu dades inventades a la pàgina de l\'emissor i accepta la credencial.',
        `Obre ${a('https://ohvea-demo.fikua.com/?lang=ca', 'la demo')}, tria «Accés amb el PID» i obre el QR amb la cartera.`,
        'Accepta. La demo només ensenya el nom, els cognoms i la data de naixement.',
      ],
    },
    conf: {
      title: 'En quin punt és',
      lead: 'L\'emissor i el verificador es proven amb la suite de conformitat de l\'OpenID Foundation, amb el perfil HAIP. La prova està programada cada setmana. Aquests són els resultats del 19 de desembre de 2026.',
      head: ['Prova (SD-JWT VC)', 'Superats', 'Per revisar', 'Omesos', 'Fallits'],
      plans: ['Emissor, la persona comença des de la cartera', 'Emissor, amb una oferta', 'Verificador'],
      note: '«Per revisar» vol dir que una persona ha de mirar la captura. «Omesos» són funcions opcionals que Ohvea no té. No és una certificació. La cartera i el format mdoc es van provar el 2026 amb una versió anterior, i encara no s\'han repetit.',
    },
    missing: {
      title: 'Què hi falta per ser com l\'ecosistema real',
      items: [
        'La cartera no comprova encara la credencial que rep, ni si l\'emissor és de fiar. Sí que mira si qui demana les dades és a la llista de confiança.',
        'Ningú no comprova la identitat: les dades s\'escriuen a mà.',
        'Les claus són al navegador, no en un element segur.',
        'Ningú no emet encara els certificats que diuen què pot demanar cada servei.',
        'La presentació d\'un PID en format mdoc encara no funciona.',
        `La feina oberta és a ${a(`${REPO}/issues`, 'GitHub')}.`,
      ],
    },
    open: {
      title: 'Què és públic',
      items: [
        `${a(REPO, 'El codi')}, amb llicència Apache 2.0. Els serveis són en Go i la cartera en TypeScript.`,
        `${a(`${EXPLORER}/catalogue.html`, 'El catàleg de credencials')} (en anglès).`,
        `${a(`${EXPLORER}/trust-lists.html`, 'Les llistes de confiança')}, amb la signatura i les versions anteriors (en anglès).`,
        `${a(`${EXPLORER}/api.html?service=issuer`, 'Les API')} de cada servei (en anglès).`,
        'Les normes que segueix: OpenID4VCI 1.0, OpenID4VP 1.0, HAIP, SD-JWT VC, ISO 18013-5, ETSI TS 119 602 i l\'ARF 3.0.',
      ],
    },
    end: { title: 'Vols saber com està fet?', lead: 'Escriu-me i digues-me per què t\'interessa. Et respon l\'Oriol.', mail: 'Escriu a hola@fikua.com' },
    foot: { privacy: 'Privacitat', terms: 'Condicions d\'ús', cookies: 'Galetes', by: 'Fikua Ohvea · un projecte de', projectsPath: 'projectes', legal: 'Textos legals', language: 'Idioma' },
  },
  es: {
    title: 'Fikua Ohvea: la cartera europea de identidad, en pequeño y completa',
    description: 'Un laboratorio de la cartera europea de identidad digital: emisor, cartera, verificador y listas de confianza que funcionan. Sandbox, con datos inventados.',
    skip: 'Saltar al contenido principal',
    nav: { label: 'Secciones', what: 'Qué es', how: 'Cómo funciona', trying: 'Pruébalo', state: 'En qué punto está' },
    demo: 'Abre la demo',
    hero: {
      title: 'La cartera europea de identidad, en pequeño y completa',
      sub: 'Fikua Ohvea tiene todas las piezas necesarias para que una persona reciba sus datos de identidad, los guarde y enseñe solo los que quiere. Sirve para entender cómo funciona, y para probarlo.',
      note: 'Sandbox. Usa solo datos inventados. Las entidades son ficticias y las credenciales no tienen validez legal.',
      wallet: 'Abre la cartera',
      alt: 'La cartera de Ohvea pide permiso para compartir tres datos: apellidos, nombre y fecha de nacimiento',
    },
    what: {
      title: 'Tres papeles y la persona en medio',
      lead: 'Quien emite los datos y quien los pide no hablan entre ellos. La cartera está en medio, y la persona decide.',
      roles: [
        ['Emisor', 'Da credenciales firmadas. Hoy hay dos: los datos de identidad (PID) y un padrón de Barcelona de prueba.'],
        ['Cartera', 'Es una aplicación web. Guarda las credenciales en el navegador de la persona y solo enseña los campos que acepta.'],
        ['Verificador', 'Pide unos datos concretos y los comprueba. También hace de puente: una web con OpenID Connect puede aceptar la cartera.'],
      ],
      trustTitle: 'Las piezas que ponen la confianza',
      trust: [
        ['Proveedor de cartera', 'Acredita ante el emisor que la cartera es auténtica.'],
        ['Registro de atestaciones', 'Dice qué es cada credencial: los campos, los formatos y si se puede revocar.'],
        ['Listas de confianza', 'Publican, firmadas, qué entidades son de fiar.'],
        ['Fikua Trust', `Emite los certificados y guarda las claves de los sellos que firman. Es ${a(`${TRUST}/es/`, 'otro proyecto')}.`],
      ],
    },
    how: {
      title: 'Del formulario a la puerta de un servicio',
      lead: 'Este es el recorrido completo de una credencial.',
      steps: [
        '<strong>La cartera se acredita.</strong> El proveedor de cartera firma que es auténtica.',
        '<strong>La persona pide el PID.</strong> Puede empezar desde la cartera y escribir los datos, o aceptar una oferta que ha preparado un operador.',
        '<strong>El emisor lo firma.</strong> Liga la credencial a una clave de la cartera. Una copia sin la clave no sirve.',
        '<strong>Un servicio pide datos.</strong> El verificador envía una petición firmada, por ejemplo: nombre, apellidos y fecha de nacimiento.',
        '<strong>La persona acepta.</strong> La cartera envía solo esos campos, cifrados.',
        '<strong>El verificador lo comprueba.</strong> Mira la firma, si el emisor está en la lista de confianza, la clave, la caducidad y si la credencial está revocada.',
      ],
    },
    videos: {
      title: 'Cómo se usa',
      lead: 'Son grabaciones de un entorno local, con datos inventados. No tienen sonido y llevan subtítulos.',
      items: [['rebre', 'Recibir los datos de identidad'], ['entrar', 'Entrar en un servicio con la cartera'], ['revocar', 'Revocar una credencial']],
    },
    trying: {
      title: 'Pruébalo en cinco minutos',
      lead: 'Solo hace falta un navegador. No escribas datos reales: el emisor guarda lo que pones.',
      steps: [
        `Abre ${a('https://ohvea-wallet.fikua.com/?lang=es', 'la cartera')} y crea una passkey.`,
        'Toca «Añade una credencial» y elige «EUDI PID» en formato <code>dc+sd-jwt</code>.',
        'Escribe datos inventados en la página del emisor y acepta la credencial.',
        `Abre ${a('https://ohvea-demo.fikua.com/?lang=es', 'la demo')}, elige «Acceso con el PID» y abre el QR con la cartera.`,
        'Acepta. La demo solo enseña el nombre, los apellidos y la fecha de nacimiento.',
      ],
    },
    conf: {
      title: 'En qué punto está',
      lead: 'El emisor y el verificador se prueban con la suite de conformidad de la OpenID Foundation, con el perfil HAIP. La prueba está programada cada semana. Estos son los resultados del 19 de diciembre de 2026.',
      head: ['Prueba (SD-JWT VC)', 'Superados', 'Por revisar', 'Omitidos', 'Fallidos'],
      plans: ['Emisor, la persona empieza desde la cartera', 'Emisor, con una oferta', 'Verificador'],
      note: '«Por revisar» quiere decir que una persona tiene que mirar la captura. «Omitidos» son funciones opcionales que Ohvea no tiene. No es una certificación. La cartera y el formato mdoc se probaron en 2026 con una versión anterior, y todavía no se han repetido.',
    },
    missing: {
      title: 'Qué falta para ser como el ecosistema real',
      items: [
        'La cartera no comprueba todavía la credencial que recibe, ni si el emisor es de fiar. Sí mira si quien pide los datos está en la lista de confianza.',
        'Nadie comprueba la identidad: los datos se escriben a mano.',
        'Las claves están en el navegador, no en un elemento seguro.',
        'Nadie emite todavía los certificados que dicen qué puede pedir cada servicio.',
        'La presentación de un PID en formato mdoc todavía no funciona.',
        `El trabajo abierto está en ${a(`${REPO}/issues`, 'GitHub')}.`,
      ],
    },
    open: {
      title: 'Qué es público',
      items: [
        `${a(REPO, 'El código')}, con licencia Apache 2.0. Los servicios son en Go y la cartera en TypeScript.`,
        `${a(`${EXPLORER}/catalogue.html`, 'El catálogo de credenciales')} (en inglés).`,
        `${a(`${EXPLORER}/trust-lists.html`, 'Las listas de confianza')}, con la firma y las versiones anteriores (en inglés).`,
        `${a(`${EXPLORER}/api.html?service=issuer`, 'Las API')} de cada servicio (en inglés).`,
        'Las normas que sigue: OpenID4VCI 1.0, OpenID4VP 1.0, HAIP, SD-JWT VC, ISO 18013-5, ETSI TS 119 602 y el ARF 3.0.',
      ],
    },
    end: { title: '¿Quieres saber cómo está hecho?', lead: 'Escríbeme y dime por qué te interesa. Te responde Oriol.', mail: 'Escribe a hola@fikua.com' },
    foot: { privacy: 'Privacidad', terms: 'Condiciones de uso', cookies: 'Cookies', by: 'Fikua Ohvea · un proyecto de', projectsPath: 'proyectos', legal: 'Textos legales', language: 'Idioma' },
  },
  en: {
    title: 'Fikua Ohvea: the European identity wallet, small and complete',
    description: 'A lab of the European digital identity wallet: an issuer, a wallet, a verifier and trust lists that work. A sandbox, with invented data.',
    skip: 'Skip to main content',
    nav: { label: 'Sections', what: 'What it is', how: 'How it works', trying: 'Try it', state: 'Where it stands' },
    demo: 'Open the demo',
    hero: {
      title: 'The European identity wallet, small and complete',
      sub: 'Fikua Ohvea has all the parts a person needs to receive their identity data, keep it and show only what they want. It is for understanding how it works, and for trying it.',
      note: 'Sandbox. Use invented data only. The entities are fictitious and the credentials have no legal validity.',
      wallet: 'Open the wallet',
      alt: 'The Ohvea wallet, in Catalan, asks for permission to share three claims: family name, given name and birth date',
    },
    what: {
      title: 'Three roles, with the person in the middle',
      lead: 'The one who issues the data and the one who asks for it do not talk to each other. The wallet is in the middle, and the person decides.',
      roles: [
        ['Issuer', 'It gives signed credentials. Today there are two: the identity data (PID) and a test residence certificate of Barcelona.'],
        ['Wallet', 'It is a web application. It keeps the credentials in the person\'s browser and shows only the fields they accept.'],
        ['Verifier', 'It asks for specific data and checks it. It is also a bridge: a site with OpenID Connect can accept the wallet.'],
      ],
      trustTitle: 'The parts that bring the trust',
      trust: [
        ['Wallet provider', 'It attests to the issuer that the wallet is genuine.'],
        ['Attestation registry', 'It says what each credential is: the fields, the formats and if it can be revoked.'],
        ['Trust lists', 'They publish, signed, which entities can be trusted.'],
        ['Fikua Trust', `It issues the certificates and keeps the keys of the seals that sign. It is ${a(`${TRUST}/en/`, 'another project')}.`],
      ],
    },
    how: {
      title: 'From the form to the door of a service',
      lead: 'This is the complete path of a credential.',
      steps: [
        '<strong>The wallet is attested.</strong> The wallet provider signs that it is genuine.',
        '<strong>The person asks for the PID.</strong> They can start from the wallet and write the data, or accept an offer that an operator prepared.',
        '<strong>The issuer signs it.</strong> It binds the credential to a key of the wallet. A copy without the key is useless.',
        '<strong>A service asks for data.</strong> The verifier sends a signed request, for example: given name, family name and birth date.',
        '<strong>The person accepts.</strong> The wallet sends only those fields, encrypted.',
        '<strong>The verifier checks it.</strong> It looks at the signature, whether the issuer is in the trust list, the key, the expiry date and whether the credential is revoked.',
      ],
    },
    videos: {
      title: 'How it is used',
      lead: 'They were recorded in a local environment, with invented data. The screens are in Catalan. They have English captions and no sound.',
      items: [['rebre', 'Receiving the identity data'], ['entrar', 'Signing in to a service with the wallet'], ['revocar', 'Revoking a credential']],
    },
    trying: {
      title: 'Try it in five minutes',
      lead: 'You only need a browser. Do not write real data: the issuer stores what you enter.',
      steps: [
        `Open ${a('https://ohvea-wallet.fikua.com/?lang=en', 'the wallet')} and create a passkey.`,
        'Tap “Add Credential” and choose “EUDI PID” in the <code>dc+sd-jwt</code> format.',
        'Write invented data on the issuer\'s page and accept the credential.',
        `Open ${a('https://ohvea-demo.fikua.com/?lang=en', 'the demo')}, choose “Access with the PID” and open the QR code with the wallet.`,
        'Accept. The demo shows only the given name, the family name and the birth date.',
      ],
    },
    conf: {
      title: 'Where it stands',
      lead: 'The issuer and the verifier are tested with the OpenID Foundation\'s conformance suite, with the HAIP profile. The test is scheduled every week. These are the results of 19 December 2026.',
      head: ['Test (SD-JWT VC)', 'Passed', 'To review', 'Skipped', 'Failed'],
      plans: ['Issuer, the person starts from the wallet', 'Issuer, with an offer', 'Verifier'],
      note: '“To review” means that a person must look at the screenshot. “Skipped” are optional features that Ohvea does not have. It is not a certification. The wallet and the mdoc format were tested in 2026 with an earlier version, and have not been tested again yet.',
    },
    missing: {
      title: 'What is missing to be like the real ecosystem',
      items: [
        'The wallet does not check yet the credential it receives, or whether its issuer can be trusted. It does look up the one asking for the data in the trust list.',
        'Nobody checks the identity: the data is written by hand.',
        'The keys are in the browser, not in a secure element.',
        'Nobody issues yet the certificates that say what each service may ask for.',
        'Presenting a PID in the mdoc format does not work yet.',
        `The open work is on ${a(`${REPO}/issues`, 'GitHub')}.`,
      ],
    },
    open: {
      title: 'What is public',
      items: [
        `${a(REPO, 'The code')}, under the Apache 2.0 licence. The services are in Go and the wallet in TypeScript.`,
        `${a(`${EXPLORER}/catalogue.html`, 'The catalogue of credentials')}.`,
        `${a(`${EXPLORER}/trust-lists.html`, 'The trust lists')}, with the signature and the earlier versions.`,
        `${a(`${EXPLORER}/api.html?service=issuer`, 'The APIs')} of each service.`,
        'The standards it follows: OpenID4VCI 1.0, OpenID4VP 1.0, HAIP, SD-JWT VC, ISO 18013-5, ETSI TS 119 602 and the ARF 3.0.',
      ],
    },
    end: { title: 'Do you want to know how it is made?', lead: 'Write to me and tell me why it interests you. Oriol will answer.', mail: 'Write to hola@fikua.com' },
    foot: { privacy: 'Privacy', terms: 'Terms of use', cookies: 'Cookies', by: 'Fikua Ohvea · a project by', projectsPath: 'projects', legal: 'Legal texts', language: 'Language' },
  },
};

module.exports = { TEXTS, CONFORMANCE };
