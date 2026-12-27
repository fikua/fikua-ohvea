// Texts of the wallet in Catalan and Spanish. The English text is the key, so
// index.html and main.ts stay readable and English needs no table.
// Protocol logs and the errors of protocol.ts stay in English.

const ca = {
    'a project by': 'un projecte de',
    'Sandbox: every credential is a test and has no legal value. Use invented data only.': 'Sandbox: totes les credencials són de prova i no tenen cap valor legal. Fes servir només dades inventades.',
    'Legal texts': 'Textos legals',
    'Privacy': 'Privacitat',
    'Terms of use': 'Condicions d\'ús',
    'Cookies and storage': 'Galetes i dades desades',
    'Licences': 'Llicències',
    'Legal notice': 'Avís legal',
    'Your Digital Wallet': 'La teva cartera digital',
    'Wallet': 'Cartera',
    'Manage your verifiable credentials securely. Authenticate with biometrics to access your wallet.': 'Guarda les teves credencials verificables amb seguretat. Entra a la cartera amb biometria.',
    'Access with passkey': 'Entra amb la passkey',
    'Uses your device biometrics (Face ID, Touch ID, fingerprint)': 'Fa servir la biometria del dispositiu (Face ID, Touch ID, empremta)',
    'Create passkey': 'Crea una passkey',
    'For the best experience, install this app first. Your credentials and passkey will be stored securely in the app.': 'Per fer-la servir millor, primer instal·la l\'aplicació. Les credencials i la passkey es guarden a l\'aplicació.',
    'Install App': 'Instal·la l\'aplicació',
    'Tap': 'Toca',
    'Share': 'Comparteix',
    'then': 'i després',
    'Add to Home Screen': 'Afegeix a la pantalla d\'inici',
    'Continue in browser': 'Continua al navegador',
    'Authenticating...': 'Comprovant la identitat...',
    'Setting up passkey...': 'Creant la passkey...',
    'Hello': 'Hola',
    'Hello,': 'Hola,',
    'Your digital identity wallet': 'La teva cartera d\'identitat digital',
    'Add Credential': 'Afegeix una credencial',
    'Scan QR': 'Escaneja un QR',
    'Install as app for the best experience': 'Instal·la-la com a aplicació per fer-la servir millor',
    'Install': 'Instal·la',
    'Credentials': 'Credencials',
    'Activity': 'Activitat',
    'Logs': 'Registre',
    'No credentials yet': 'Encara no hi ha cap credencial',
    'Tap "Add Credential" to receive your first credential': 'Toca «Afegeix una credencial» per rebre la primera',
    'No activity yet': 'Encara no hi ha activitat',
    'Your credential activity will appear here': 'Aquí veuràs què has fet amb les credencials',
    'No logs yet': 'Encara no hi ha res al registre',
    'Protocol activity will appear here when you scan a QR or add a credential': 'Aquí veuràs els passos del protocol quan escanegis un QR o afegeixis una credencial',
    'Processing...': 'Processant...',
    'Review Credential': 'Revisa la credencial',
    'The following credential has been issued. Review the details before storing it.': 'S\'ha emès aquesta credencial. Revisa\'n les dades abans de guardar-la.',
    'Decline': 'Rebutja',
    'Accept & Store': 'Accepta i guarda',
    'Share Credential': 'Comparteix la credencial',
    'The verifier will receive exactly this data.': 'El verificador rebrà exactament aquestes dades.',
    'What to share': 'Què comparteixes',
    'Optional': 'Opcional',
    'Do not share': 'No ho comparteixis',
    'Which one': 'Quina',
    '(always visible)': '(sempre visible)',
    'Photo or biometric data': 'Foto o dada biomètrica',
    'Your photo is biometric data. Share it only if you trust who asks for it.': 'La foto és una dada biomètrica. Comparteix-la només si confies en qui la demana.',
    'Your credential does not have all the data asked for. No data was sent. Type:': 'La teva credencial no té totes les dades que et demanen. No s\'ha enviat cap dada. Tipus:',
    'Rejected: the request is not well formed': 'Rebutjada: la petició del verificador no és correcta. No s\'ha enviat cap dada.',
    'Credential shared': 'Credencial compartida',
    'The service received your credential. Go back to the page where you started: it continues by itself.': 'El servei ha rebut la credencial. Torna a la pàgina on has començat: continua sola.',
    'Back to Wallet': 'Torna a la cartera',
    'It did not work': 'No ha funcionat',
    'Credential Details': 'Detalls de la credencial',
    'Delete Credential': 'Esborra la credencial',
    'Delete this credential? This cannot be undone.': 'Vols esborrar aquesta credencial? No es pot desfer.',
    'Scan QR Code': 'Escaneja un codi QR',
    'Scanning...': 'Escanejant...',
    'Camera access not available': 'No es pot fer servir la càmera',
    'Or paste credential offer URI:': 'O enganxa l\'adreça de l\'oferta:',
    'Submit': 'Envia',
    'Fetching available credentials...': 'Buscant les credencials disponibles...',
    'Transaction Code': 'Codi de la transacció',
    'Enter the transaction code provided by the issuer:': 'Escriu el codi que t\'ha donat l\'emissor:',
    'Cancel': 'Cancel·la',
    'Dismiss': 'Tanca',
    'Enter code': 'Escriu el codi',
    'Go back': 'Enrere',
    'Logout': 'Surt',
    'Toggle privacy mode': 'Amaga o mostra les dades',
    'Toggle theme': 'Canvia el tema',
    'Language': 'Idioma',
    'Tap the Share button, then "Add to Home Screen"': 'Toca el botó de compartir i després «Afegeix a la pantalla d\'inici»',
    'Given Name': 'Nom',
    'Family Name': 'Cognoms',
    'Date of Birth': 'Data de naixement',
    'Issuing Authority': 'Autoritat emissora',
    'Issuing Country': 'País emissor',
    'Country': 'País',
    'Region': 'Regió',
    'Locality': 'Municipi',
    'Credential Type': 'Tipus de credencial',
    'Issuer': 'Emissor',
    'Subject': 'Titular',
    'Issued At': 'Emesa el',
    'Expires At': 'Caduca el',
    'Credential': 'Credencial',
    'VALID': 'VÀLIDA',
    'EXPIRED': 'CADUCADA',
    'REVOKED': 'REVOCADA',
    'SUSPENDED': 'SUSPESA',
    'NOT CHECKED': 'SENSE COMPROVAR',
    'Credential revoked': 'L\'emissor ha revocat la credencial',
    'Checking the credential...': 'Comprovant la credencial...',
    'The signature of the credential is not correct. It was not stored.': 'La signatura de la credencial no és correcta. No s\'ha guardat.',
    'The credential is not for this wallet. It was not stored.': 'La credencial no és per a aquesta cartera. No s\'ha guardat.',
    'The credential has already expired. It was not stored.': 'La credencial ja ha caducat. No s\'ha guardat.',
    'The credential is not valid yet. It was not stored.': 'La credencial encara no és vàlida. No s\'ha guardat.',
    'Your credential has expired, or the issuer revoked or suspended it. No data was sent.': 'La teva credencial ha caducat, o l\'emissor l\'ha revocada o suspesa. No s\'ha enviat cap dada.',
    'Issued:': 'Emesa:',
    'Claims': 'Dades',
    'Metadata': 'Metadades',
    'Format': 'Format',
    'Formats': 'Formats',
    'Algorithm': 'Algorisme',
    'Issuer URL': 'Adreça de l\'emissor',
    'Issued': 'Emesa',
    'Expires': 'Caduca',
    'No expiry': 'No caduca',
    'Unknown': 'Desconegut',
    'Credential deleted': 'Credencial esborrada',
    'Issuance failed': 'L\'emissió ha fallat',
    'Credential received': 'Credencial rebuda',
    'Credential presented': 'Credencial presentada',
    'Fetching issuer metadata...': 'Llegint les metadades de l\'emissor...',
    'Requesting access token...': 'Demanant el token d\'accés...',
    'Requesting nonce...': 'Demanant el nonce...',
    'Requesting credential...': 'Demanant la credencial...',
    'Generating PKCE challenge...': 'Generant el repte PKCE...',
    'Generating cryptographic keys...': 'Generant les claus...',
    'Sending authorization request...': 'Enviant la petició d\'autorització...',
    'Exchanging authorization code...': 'Bescanviant el codi d\'autorització...',
    'Generating proof...': 'Generant la prova...',
    'Starting wallet-initiated issuance...': 'Començant l\'emissió des de la cartera...',
    'Fetching verification request...': 'Llegint la petició del verificador...',
    'Searching for matching credential...': 'Buscant una credencial que serveixi...',
    'Building VP Token...': 'Preparant la presentació...',
    'Sending presentation to verifier...': 'Enviant la presentació al verificador...',
    'Presentation complete!': 'Presentació feta!',
    'Invalid authorization endpoint in the issuer metadata': 'L\'adreça d\'autorització de l\'emissor no és vàlida',
    'No flow state found for authorization callback': 'No s\'ha trobat l\'emissió que havies començat. Torna-ho a provar.',
    'The metadata belongs to another issuer': 'Les metadades són d\'un altre emissor',
    'The issuer does not have the credential of the offer': 'L\'emissor no té la credencial de l\'oferta',
    'The issuer does not say how to ask for this credential': 'L\'emissor no diu com s\'ha de demanar aquesta credencial',
    'The wallet does not know the format of this credential': 'La cartera no coneix el format d\'aquesta credencial',
    'The issuer asks for an encryption that the wallet does not have': 'L\'emissor demana un xifratge que la cartera no té',
    'The answer of the issuer is not well encrypted': 'La resposta de l\'emissor no està ben xifrada',
    'The issuer sent a credential of another type': 'L\'emissor ha enviat una credencial d\'un altre tipus. No s\'ha desat.',
    'The answer comes from another server': 'La resposta ve d\'un altre servidor',
    'The issuance was cancelled': 'S\'ha cancel·lat l\'emissió. No s\'ha desat cap credencial.',
    'The issuer could not authorize the issuance': 'L\'emissor no ha pogut autoritzar l\'emissió',
    'Authorization state mismatch': 'La resposta no correspon a la petició que havies començat',
    'No credential configurations available': 'L\'emissor no té cap credencial disponible',
    'Missing request_uri in OID4VP request': 'A la petició del verificador li falta request_uri',
    'Rejected: client_id in the request does not match the signed request object': 'Rebutjada: el client_id no coincideix amb el de la petició signada',
    'Rejected: redirect_uri must not be present with direct_post': 'Rebutjada: amb direct_post no hi pot haver redirect_uri',
    'The identity of who asks for your data could not be verified. The request is not trustworthy. No data was sent.': 'No s\'ha pogut comprovar la identitat de qui et demana les dades. La petició no és de confiança. No s\'ha enviat cap dada.',
    'Rejected: the verifier does not ask for an encrypted answer': 'Rebutjada: el verificador no demana la resposta xifrada. No s\'ha enviat cap dada.',
    'Rejected: unsupported transaction_data type': 'Rebutjada: el tipus de transaction_data no s\'admet',
    'No matching credential found for type:': 'No tens cap credencial d\'aquest tipus:',
    'The data was sent, but the verifier returned an invalid address to continue': 'Les dades s\'han enviat, però el verificador ha tornat una adreça no vàlida per continuar',
    'Presentation failed': 'La presentació ha fallat',
};

/** An English text that has a translation. */
export type Msg = keyof typeof ca;

const es: Record<Msg, string> = {
    'a project by': 'un proyecto de',
    'Sandbox: every credential is a test and has no legal value. Use invented data only.': 'Sandbox: todas las credenciales son de prueba y no tienen ningún valor legal. Usa solo datos inventados.',
    'Legal texts': 'Textos legales',
    'Privacy': 'Privacidad',
    'Terms of use': 'Condiciones de uso',
    'Cookies and storage': 'Cookies y datos guardados',
    'Licences': 'Licencias',
    'Legal notice': 'Aviso legal',
    'Your Digital Wallet': 'Tu cartera digital',
    'Wallet': 'Cartera',
    'Manage your verifiable credentials securely. Authenticate with biometrics to access your wallet.': 'Guarda tus credenciales verificables con seguridad. Entra en la cartera con biometría.',
    'Access with passkey': 'Entra con la passkey',
    'Uses your device biometrics (Face ID, Touch ID, fingerprint)': 'Usa la biometría del dispositivo (Face ID, Touch ID, huella)',
    'Create passkey': 'Crea una passkey',
    'For the best experience, install this app first. Your credentials and passkey will be stored securely in the app.': 'Para usarla mejor, primero instala la aplicación. Las credenciales y la passkey se guardan en la aplicación.',
    'Install App': 'Instala la aplicación',
    'Tap': 'Toca',
    'Share': 'Compartir',
    'then': 'y después',
    'Add to Home Screen': 'Añadir a pantalla de inicio',
    'Continue in browser': 'Continúa en el navegador',
    'Authenticating...': 'Comprobando la identidad...',
    'Setting up passkey...': 'Creando la passkey...',
    'Hello': 'Hola',
    'Hello,': 'Hola,',
    'Your digital identity wallet': 'Tu cartera de identidad digital',
    'Add Credential': 'Añade una credencial',
    'Scan QR': 'Escanea un QR',
    'Install as app for the best experience': 'Instálala como aplicación para usarla mejor',
    'Install': 'Instala',
    'Credentials': 'Credenciales',
    'Activity': 'Actividad',
    'Logs': 'Registro',
    'No credentials yet': 'Todavía no hay ninguna credencial',
    'Tap "Add Credential" to receive your first credential': 'Toca «Añade una credencial» para recibir la primera',
    'No activity yet': 'Todavía no hay actividad',
    'Your credential activity will appear here': 'Aquí verás qué has hecho con las credenciales',
    'No logs yet': 'Todavía no hay nada en el registro',
    'Protocol activity will appear here when you scan a QR or add a credential': 'Aquí verás los pasos del protocolo cuando escanees un QR o añadas una credencial',
    'Processing...': 'Procesando...',
    'Review Credential': 'Revisa la credencial',
    'The following credential has been issued. Review the details before storing it.': 'Se ha emitido esta credencial. Revisa sus datos antes de guardarla.',
    'Decline': 'Rechaza',
    'Accept & Store': 'Acepta y guarda',
    'Share Credential': 'Comparte la credencial',
    'The verifier will receive exactly this data.': 'El verificador recibirá exactamente estos datos.',
    'What to share': 'Qué compartes',
    'Optional': 'Opcional',
    'Do not share': 'No lo compartas',
    'Which one': 'Cuál',
    '(always visible)': '(siempre visible)',
    'Photo or biometric data': 'Foto o dato biométrico',
    'Your photo is biometric data. Share it only if you trust who asks for it.': 'La foto es un dato biométrico. Compártela solo si confías en quien la pide.',
    'Your credential does not have all the data asked for. No data was sent. Type:': 'Tu credencial no tiene todos los datos que te piden. No se ha enviado ningún dato. Tipo:',
    'Rejected: the request is not well formed': 'Rechazada: la petición del verificador no es correcta. No se ha enviado ningún dato.',
    'Credential shared': 'Credencial compartida',
    'The service received your credential. Go back to the page where you started: it continues by itself.': 'El servicio ha recibido la credencial. Vuelve a la página donde has empezado: continúa sola.',
    'Back to Wallet': 'Vuelve a la cartera',
    'It did not work': 'No ha funcionado',
    'Credential Details': 'Detalles de la credencial',
    'Delete Credential': 'Borra la credencial',
    'Delete this credential? This cannot be undone.': '¿Quieres borrar esta credencial? No se puede deshacer.',
    'Scan QR Code': 'Escanea un código QR',
    'Scanning...': 'Escaneando...',
    'Camera access not available': 'No se puede usar la cámara',
    'Or paste credential offer URI:': 'O pega la dirección de la oferta:',
    'Submit': 'Envía',
    'Fetching available credentials...': 'Buscando las credenciales disponibles...',
    'Transaction Code': 'Código de la transacción',
    'Enter the transaction code provided by the issuer:': 'Escribe el código que te ha dado el emisor:',
    'Cancel': 'Cancela',
    'Dismiss': 'Cierra',
    'Enter code': 'Escribe el código',
    'Go back': 'Atrás',
    'Logout': 'Sal',
    'Toggle privacy mode': 'Oculta o muestra los datos',
    'Toggle theme': 'Cambia el tema',
    'Language': 'Idioma',
    'Tap the Share button, then "Add to Home Screen"': 'Toca el botón de compartir y después «Añadir a pantalla de inicio»',
    'Given Name': 'Nombre',
    'Family Name': 'Apellidos',
    'Date of Birth': 'Fecha de nacimiento',
    'Issuing Authority': 'Autoridad emisora',
    'Issuing Country': 'País emisor',
    'Country': 'País',
    'Region': 'Región',
    'Locality': 'Municipio',
    'Credential Type': 'Tipo de credencial',
    'Issuer': 'Emisor',
    'Subject': 'Titular',
    'Issued At': 'Emitida el',
    'Expires At': 'Caduca el',
    'Credential': 'Credencial',
    'VALID': 'VÁLIDA',
    'EXPIRED': 'CADUCADA',
    'REVOKED': 'REVOCADA',
    'SUSPENDED': 'SUSPENDIDA',
    'NOT CHECKED': 'SIN COMPROBAR',
    'Credential revoked': 'El emisor ha revocado la credencial',
    'Checking the credential...': 'Comprobando la credencial...',
    'The signature of the credential is not correct. It was not stored.': 'La firma de la credencial no es correcta. No se ha guardado.',
    'The credential is not for this wallet. It was not stored.': 'La credencial no es para esta cartera. No se ha guardado.',
    'The credential has already expired. It was not stored.': 'La credencial ya ha caducado. No se ha guardado.',
    'The credential is not valid yet. It was not stored.': 'La credencial todavía no es válida. No se ha guardado.',
    'Your credential has expired, or the issuer revoked or suspended it. No data was sent.': 'Tu credencial ha caducado, o el emisor la ha revocado o suspendido. No se ha enviado ningún dato.',
    'Issued:': 'Emitida:',
    'Claims': 'Datos',
    'Metadata': 'Metadatos',
    'Format': 'Formato',
    'Formats': 'Formatos',
    'Algorithm': 'Algoritmo',
    'Issuer URL': 'Dirección del emisor',
    'Issued': 'Emitida',
    'Expires': 'Caduca',
    'No expiry': 'No caduca',
    'Unknown': 'Desconocido',
    'Credential deleted': 'Credencial borrada',
    'Issuance failed': 'La emisión ha fallado',
    'Credential received': 'Credencial recibida',
    'Credential presented': 'Credencial presentada',
    'Fetching issuer metadata...': 'Leyendo los metadatos del emisor...',
    'Requesting access token...': 'Pidiendo el token de acceso...',
    'Requesting nonce...': 'Pidiendo el nonce...',
    'Requesting credential...': 'Pidiendo la credencial...',
    'Generating PKCE challenge...': 'Generando el reto PKCE...',
    'Generating cryptographic keys...': 'Generando las claves...',
    'Sending authorization request...': 'Enviando la petición de autorización...',
    'Exchanging authorization code...': 'Canjeando el código de autorización...',
    'Generating proof...': 'Generando la prueba...',
    'Starting wallet-initiated issuance...': 'Empezando la emisión desde la cartera...',
    'Fetching verification request...': 'Leyendo la petición del verificador...',
    'Searching for matching credential...': 'Buscando una credencial que sirva...',
    'Building VP Token...': 'Preparando la presentación...',
    'Sending presentation to verifier...': 'Enviando la presentación al verificador...',
    'Presentation complete!': '¡Presentación hecha!',
    'Invalid authorization endpoint in the issuer metadata': 'La dirección de autorización del emisor no es válida',
    'No flow state found for authorization callback': 'No se ha encontrado la emisión que habías empezado. Vuelve a probarlo.',
    'The metadata belongs to another issuer': 'Los metadatos son de otro emisor',
    'The issuer does not have the credential of the offer': 'El emisor no tiene la credencial de la oferta',
    'The issuer does not say how to ask for this credential': 'El emisor no dice cómo hay que pedir esta credencial',
    'The wallet does not know the format of this credential': 'La cartera no conoce el formato de esta credencial',
    'The issuer asks for an encryption that the wallet does not have': 'El emisor pide un cifrado que la cartera no tiene',
    'The answer of the issuer is not well encrypted': 'La respuesta del emisor no está bien cifrada',
    'The issuer sent a credential of another type': 'El emisor ha enviado una credencial de otro tipo. No se ha guardado.',
    'The answer comes from another server': 'La respuesta viene de otro servidor',
    'The issuance was cancelled': 'Se ha cancelado la emisión. No se ha guardado ninguna credencial.',
    'The issuer could not authorize the issuance': 'El emisor no ha podido autorizar la emisión',
    'Authorization state mismatch': 'La respuesta no corresponde a la petición que habías empezado',
    'No credential configurations available': 'El emisor no tiene ninguna credencial disponible',
    'Missing request_uri in OID4VP request': 'A la petición del verificador le falta request_uri',
    'Rejected: client_id in the request does not match the signed request object': 'Rechazada: el client_id no coincide con el de la petición firmada',
    'Rejected: redirect_uri must not be present with direct_post': 'Rechazada: con direct_post no puede haber redirect_uri',
    'The identity of who asks for your data could not be verified. The request is not trustworthy. No data was sent.': 'No se ha podido comprobar la identidad de quien te pide los datos. La petición no es de confianza. No se ha enviado ningún dato.',
    'Rejected: the verifier does not ask for an encrypted answer': 'Rechazada: el verificador no pide la respuesta cifrada. No se ha enviado ningún dato.',
    'Rejected: unsupported transaction_data type': 'Rechazada: el tipo de transaction_data no se admite',
    'No matching credential found for type:': 'No tienes ninguna credencial de este tipo:',
    'The data was sent, but the verifier returned an invalid address to continue': 'Los datos se han enviado, pero el verificador ha devuelto una dirección no válida para continuar',
    'Presentation failed': 'La presentación ha fallado',
};

export type Lang = 'ca' | 'es' | 'en';
const LANGS: readonly Lang[] = ['ca', 'es', 'en'];
const LANG_KEY = 'ohvea-lang';
const TABLES: Record<Lang, Record<string, string>> = { ca, es, en: {} };

const asLang = (value: unknown): Lang | null => LANGS.find(l => l === value) ?? null;

/** The language of the link (?lang=), else the saved one, else the browser's, else English. */
export function pickLang(search: string, saved: string | null, browser: readonly string[]): Lang {
    const asked = asLang(new URLSearchParams(search).get('lang')) ?? asLang(saved);
    if (asked) return asked;
    for (const tag of browser) {
        const lang = asLang(tag.toLowerCase().split('-')[0]);
        if (lang) return lang;
    }
    return 'en';
}

let lang: Lang = 'en';

/** Sets the language of the page. It is saved, so it survives the trip to the issuer. */
export function setLang(next: Lang): void {
    lang = next;
    localStorage.setItem(LANG_KEY, next);
    document.documentElement.lang = next;
}

export const currentLang = (): Lang => lang;

/** Translates a text of the wallet. */
export const t = (msg: Msg): string => tr(msg);

/** Translates a text that may come from elsewhere: without a translation it returns as it is. */
export const tr = (msg: string): string => (Object.hasOwn(TABLES[lang], msg) ? TABLES[lang][msg] : msg);

const ATTRIBUTES = ['aria-label', 'placeholder'];

/** Translates the texts written in the HTML under root. */
export function translateDom(root: HTMLElement): void {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
        const node = walker.currentNode as Text;
        const text = node.data.trim().replace(/\s+/g, ' ');
        if (text && tr(text) !== text) node.data = node.data.replace(node.data.trim(), () => tr(text));
    }
    for (const name of ATTRIBUTES) {
        root.querySelectorAll(`[${name}]`).forEach(el => el.setAttribute(name, tr(el.getAttribute(name)!)));
    }
}

const FIKUA_PATHS: Record<Lang, { notice: string; projects: string }> = {
    ca: { notice: 'avis-legal', projects: 'projectes' },
    es: { notice: 'aviso-legal', projects: 'proyectos' },
    en: { notice: 'legal-notice', projects: 'projects' },
};

/** Points the footer to the pages in the language of the wallet: the legal texts at fikua.com, the licences on the landing page. */
function linkFooter(): void {
    const fikua = `https://fikua.com/${lang}/`;
    const ohvea = `https://ohvea.fikua.com/${lang}/`;
    const urls: Record<string, string> = {
        home: ohvea,
        fikua: `${fikua}${FIKUA_PATHS[lang].projects}/`,
        notice: `${fikua}${FIKUA_PATHS[lang].notice}/`,
    };
    document.querySelectorAll<HTMLAnchorElement>('[data-link]').forEach(a => {
        const page = a.dataset.link!;
        a.href = urls[page] ?? (page === 'licenses' ? `${ohvea}legal/licenses/` : `${fikua}legal/ohvea/${page}/`);
    });
    document.querySelector(`[data-lang="${lang}"]`)?.setAttribute('aria-current', 'true');
}

/** Picks the language, translates the page and points the footer to it. */
export function initI18n(): void {
    setLang(pickLang(location.search, localStorage.getItem(LANG_KEY), navigator.languages ?? [navigator.language]));
    translateDom(document.body);
    linkFooter();
}
