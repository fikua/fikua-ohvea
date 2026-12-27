// Small helpers to build the page.
import { t, type Msg } from './i18n';
import { MIN_PASSWORD } from './backup';

export const $ = (id: string): HTMLElement => document.getElementById(id)!;

export function element<K extends keyof HTMLElementTagNameMap>(
    tag: K, className = '', text = '', ...children: Node[]
): HTMLElementTagNameMap[K] {
    const e = document.createElement(tag);
    if (className) e.className = className;
    e.append(text, ...children);
    return e;
}

export function button(text: Msg, onClick: () => unknown, className = 'btn'): HTMLButtonElement {
    const b = element('button', className, t(text));
    b.type = 'button';
    b.addEventListener('click', () => { void onClick(); });
    return b;
}

/** Gives a file to the person. */
export function download(name: string, content: string, type: string): void {
    const link = element('a');
    link.href = URL.createObjectURL(new Blob([content], { type }));
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export interface FileAnswer { password: string; picked: string[] }

/**
 * Asks for the password of a file and, with choices, for what goes in it. Null
 * when the person cancels.
 */
export function askPassword(title: Msg, help: Msg, choices: { id: string; text: string }[] = []): Promise<FileAnswer | null> {
    return new Promise(resolve => {
        const dialog = $('password-modal') as HTMLDialogElement;
        $('password-title').textContent = t(title);
        $('password-help').textContent = t(help);
        const input = $('password-input') as HTMLInputElement;
        input.value = '';
        input.minLength = MIN_PASSWORD;
        const boxes = choices.map(({ id, text }) => {
            const box = element('input');
            box.type = 'checkbox';
            box.value = id;
            box.checked = true;
            return { box, label: element('label', 'choice', '', box, document.createTextNode(' ' + text)) };
        });
        $('password-choices').replaceChildren(...boxes.map(b => b.label));
        const end = (answer: FileAnswer | null) => {
            input.value = '';
            dialog.onclose = null;
            dialog.close();
            resolve(answer);
        };
        ($('password-form') as HTMLFormElement).onsubmit = event => {
            event.preventDefault();
            end({ password: input.value, picked: boxes.filter(b => b.box.checked).map(b => b.box.value) });
        };
        $('btn-password-cancel').onclick = () => end(null);
        dialog.onclose = () => resolve(null);
        dialog.showModal();
    });
}
