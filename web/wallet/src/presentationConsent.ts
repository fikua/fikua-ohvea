// The screen where the person sees what a verifier will get and chooses with
// which credentials (ARF 3.0, OIA_06, OIA_10, OIA_11, RPA_07 and RPA_07c).
import { isBiometric, queriesToAnswer, type Candidate, type Plan, type SharedClaim } from './dcql';
import { t } from './i18n';
import type { StoredCredential } from './types';

/** How the wallet writes names and values, the same as on its other screens. */
export interface Texts {
    credential(c: StoredCredential): string;
    /** What tells two credentials with the same name apart. */
    detail(c: StoredCredential): string;
    label(name: string): string;
    value(name: string, value: unknown): string;
}

/**
 * Draws the choices and the data in root, and draws again when the person
 * changes one. onChange gets what would be sent now, by query id; it is empty
 * when the person has chosen nothing.
 */
export function drawPresentationConsent(
    root: HTMLElement, plan: Plan, texts: Texts, onChange: (chosen: Map<string, Candidate>) => void,
): void {
    // What is optional starts as not shared: the person decides to give more.
    const picked: number[] = plan.choices.map(choice => (choice.required ? 0 : -1));
    const which = new Map<string, number>();

    const draw = () => {
        const chosen = new Map<string, Candidate>();
        for (const id of queriesToAnswer(plan, picked)) chosen.set(id, plan.candidates.get(id)![which.get(id) ?? 0]);

        const parts: HTMLElement[] = [];
        plan.choices.forEach((choice, i) => {
            const options = choice.options.map((ids, n) => ({
                value: n,
                text: ids.map(id => texts.credential(plan.candidates.get(id)![which.get(id) ?? 0].credential)).join(' + '),
            }));
            if (!choice.required) options.unshift({ value: -1, text: t('Do not share') });
            if (options.length > 1) {
                parts.push(selector(t(choice.required ? 'What to share' : 'Optional'), options, picked[i], n => { picked[i] = n; draw(); }));
            }
        });
        for (const [id, candidate] of chosen) {
            const all = plan.candidates.get(id)!;
            const title = element('h3', 'consent-credential', texts.credential(candidate.credential));
            parts.push(title);
            if (all.length > 1) {
                const options = all.map((c, n) => ({ value: n, text: texts.credential(c.credential) + ' · ' + texts.detail(c.credential) }));
                parts.push(selector(t('Which one'), options, which.get(id) ?? 0, n => { which.set(id, n); draw(); }));
            }
            if (candidate.shares.some(isBiometric)) {
                parts.push(element('p', 'consent-warning', t('Your photo is biometric data. Share it only if you trust who asks for it.')));
            }
            parts.push(...candidate.shares.map(claim => row(claim, candidate, texts)));
        }
        root.replaceChildren(...parts);
        onChange(chosen);
    };
    draw();
}

function row(claim: SharedClaim, candidate: Candidate, texts: Texts): HTMLElement {
    // The namespace of an mdoc says nothing to the person.
    const names = (candidate.credential.format === 'mso_mdoc' ? claim.path.slice(1) : claim.path)
        .filter(part => typeof part === 'string');
    const div = element('div', 'consent-claim');
    const label = element('span', 'consent-claim-label', names.map(texts.label).join(' › '));
    if (claim.always) label.append(' ', element('small', '', t('(always visible)')));
    const value = isBiometric(claim) ? t('Photo or biometric data') : texts.value(names[names.length - 1] ?? '', claim.value);
    div.append(label, element('span', 'consent-claim-value', value));
    return div;
}

function selector(
    label: string, options: { value: number; text: string }[], selected: number, onPick: (value: number) => void,
): HTMLElement {
    const box = element('label', 'consent-choice', label);
    const select = document.createElement('select');
    for (const { value, text } of options) select.append(new Option(text, String(value), false, value === selected));
    select.addEventListener('change', () => onPick(Number(select.value)));
    box.append(select);
    return box;
}

function element(tag: string, className: string, text = ''): HTMLElement {
    const e = document.createElement(tag);
    if (className) e.className = className;
    e.textContent = text;
    return e;
}
