// The third-party licences of the Ohvea sites. The other legal texts of Ohvea
// are at fikua.com (fikua-website legal/ohvea; fikua-docs docs/legal/README.md):
// the footer links to them, and their old addresses here redirect (build.js).
const DATE = '2026-12-23';

const table = (head, rows) => `<div class="tbl"><table><thead><tr>${head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c, i) => (i ? `<td>${c}</td>` : `<th scope="row">${c}</th>`)).join('')}</tr>`).join('')}</tbody></table></div>`;


const LICENSES = [
  ['Geist', 'SIL OFL 1.1', 'https://ohvea.fikua.com/assets/fonts/Geist-OFL.txt'],
  ['@peculiar/x509, cbor-x, jose, qr-scanner, tsyringe, workbox', 'MIT', 'https://ohvea-wallet.fikua.com/licenses.txt'],
  ['reflect-metadata', 'Apache 2.0', 'https://ohvea-wallet.fikua.com/licenses.txt'],
  ['asn1js, tslib', 'BSD-3-Clause, 0BSD', 'https://ohvea-wallet.fikua.com/licenses.txt'],
];
const licenseTable = (head, see) => table(head, LICENSES.map(([name, id, url]) => [name, id, `<a href="${url}">${see}</a>`]));

const LEGAL = {
  ca: {
    updated: `Última actualització: ${DATE}`,
    back: 'Torna a Fikua Ohvea',
    notice: ['Avís legal', 'https://fikua.com/ca/avis-legal/'],
    docs: {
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
      licenses: ['Third-party licences', `
<p>The Ohvea sites use these components. The code of Ohvea is under the <a href="https://github.com/fikua/fikua-ohvea/blob/main/LICENSE">Apache 2.0 licence</a>.</p>
${licenseTable(['Component', 'Licence', 'Text'], 'Full text')}
<p>The libraries of the services are in the files <code>go.mod</code> and <code>package.json</code> of the <a href="https://github.com/fikua/fikua-ohvea">repository</a>.</p>`],
    },
  },
};

module.exports = { LEGAL };
