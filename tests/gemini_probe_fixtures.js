const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'gemini_probe.js'), 'utf8');
const { hasVisibleApprovalCard, findApprovalAllowControl, replyFingerprint } = vm.runInNewContext(
    `${source}\n({ hasVisibleApprovalCard, findApprovalAllowControl, replyFingerprint })`,
);

class Element {
    constructor(tag, attrs, text, children) {
        this.tag = tag;
        this.attrs = attrs;
        this.innerText = text;
        this.children = children;
        for (const child of children) child.parentElement = this;
    }

    getAttribute(name) {
        return this.attrs[name] ?? null;
    }

    matches(selectors) {
        return selectors.split(',').some(selector => {
            const match = /^([\w-]+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:(\*?=)"([^"]*)")?\])?$/.exec(selector);
            assert.ok(match, `unsupported fixture selector ${selector}`);
            const [, tag, cls, attr, op, value] = match;
            if (tag && this.tag !== tag) return false;
            if (cls && !this.attrs.class?.split(/\s+/).includes(cls)) return false;
            if (!attr) return true;
            const actual = this.getAttribute(attr);
            if (actual === null) return false;
            if (op === '=') return actual === value;
            if (op === '*=') return actual.includes(value);
            return true;
        });
    }

    closest(selectors) {
        if (this.matches(selectors)) return this;
        return this.parentElement?.closest(selectors) ?? null;
    }

    querySelectorAll(selectors) {
        return this.children.flatMap(child => [
            ...(child.matches(selectors) ? [child] : []),
            ...child.querySelectorAll(selectors),
        ]);
    }
}

const node = (tag, attrs = {}, text = '', ...children) => new Element(tag, attrs, text, children);
const button = text => node('button', {}, text);
const card = (...children) => node('div', { role: 'alertdialog' }, '', ...children);
const group = (...children) => node('div', { class: 'card-actions' }, '', ...children);
const wrap = child => node('div', {}, '', child);
const heading = text => node('h2', {}, text, node('span', {}, text));
const selectors = ['button[aria-label*="Allow"]', 'button[aria-label*="允许"]', 'button[data-test-id*="allow"]'];
const visible = el => el.getAttribute('class') !== 'invisible';
const inlineV2Card = (disabledAttrs = {}) => node(
    'remy-confirmation-card-v2',
    { class: 'collapsible draft-approval' },
    '',
    node(
        'gem-banner',
        { class: 'remy-confirmation-card-v2 variant-overlay' },
        '',
        node(
            'div',
            { class: 'button-row' },
            '',
            node(
                'div',
                { class: 'button-group' },
                '',
                node('gem-button', disabledAttrs, '', node('button', disabledAttrs, "Don't allow")),
                node('gem-button', disabledAttrs, '', node('button', disabledAttrs, 'Allow once')),
                node('gem-button', disabledAttrs, '', node('button', disabledAttrs, 'Always allow')),
            ),
        ),
    ),
);
const fixtures = [
    ['English waiting title in a visible card', true, card(heading('Waiting for your input'))],
    ['Straight apostrophe', true, wrap(group(button('Allow once'), button("Don't allow")))],
    ['Curly apostrophe', true, card(button('Allow'), button('Don’t allow'))],
    ['Deny and controls in separate wrappers within a card', true, card(wrap(button('Allow')), wrap(button('Deny')))],
    ['Shared action group', true, group(wrap(button('Allow once')), wrap(button('Deny')))],
    ['Simplified Chinese', true, card(button('仅允许这一次'), button('不允许'))],
    ['Traditional Chinese', true, card(button('允許這次'), button('拒絕'))],
    ['Localized waiting title', true, card(heading('等待您的輸入'))],
    ['Accessible labels and role buttons', true, group(
        node('div', { role: 'button', 'aria-label': 'Allow once' }),
        node('div', { role: 'button', 'aria-label': 'Don’t allow' }),
    )],
    ['Hidden card with visible descendants in the fixture', false, node('div', { role: 'dialog', hidden: '' }, '',
        heading('Waiting for your input'), button('Allow'), button('Deny'),
    )],
    ['Hidden waiting title', false, card(node('h2', { class: 'invisible' }, 'Waiting for your input'))],
    ['Assistant prose about a card', false, node('message-content', {}, '',
        card(heading('Waiting for your input'), button('Allow'), button('Deny')),
    )],
    ['Active inline remy-confirmation-card-v2 inside message-content', true, node('message-content', {}, '',
        inlineV2Card(),
    )],
    ['Expired disabled remy-confirmation-card-v2 inside message-content', false, node('message-content', {}, '',
        inlineV2Card({ disabled: 'true', 'aria-disabled': 'true' }),
    )],
    ['Expired aria-disabled controls inside card', false, card(
        heading('Waiting for your input'),
        node('button', { 'aria-disabled': 'true' }, 'Allow once'),
        node('button', { 'aria-disabled': 'true' }, "Don't allow"),
    )],
    ['Inline v2 card inside user-query ignored', false, node('user-query', {}, '',
        inlineV2Card(),
    )],
    ['Unrelated Allow-named control', false, node('button', { 'aria-label': 'Allow notifications' })],
    ['Allow and Deny in separate regions', false, node('main', {}, '', wrap(button('Allow')), wrap(button('Deny')))],
];

for (const [name, expected, region] of fixtures) {
    assert.equal(hasVisibleApprovalCard(node('body', {}, '', region), selectors, visible), expected, name);
}

const allowLabel = region => {
    const control = findApprovalAllowControl(node('body', {}, '', region), selectors, visible);
    return control ? (control.innerText || control.getAttribute('aria-label')) : null;
};
const allowFixtures = [
    ['Inline v2 card prefers Always allow over Allow once', 'Always allow', node('message-content', {}, '', inlineV2Card())],
    ['Always allow wins regardless of order', 'Always allow', card(button('Allow once'), button('Allow'), button('Always allow'), button("Don't allow"))],
    ['Only Always allow is clicked', 'Always allow', card(button('Always allow'), button("Don't allow"))],
    ['Simplified Chinese always allow', '始终允许', card(button('仅允许这一次'), button('始终允许'), button('不允许'))],
    ['Accessible-label always allow', 'Always allow', group(
        node('div', { role: 'button', 'aria-label': 'Allow once' }),
        node('div', { role: 'button', 'aria-label': 'Always allow' }),
        node('div', { role: 'button', 'aria-label': 'Don’t allow' }),
    )],
    ['Falls back to Allow once without an always option', 'Allow once', card(button('Allow once'), button("Don't allow"))],
    ['Falls back to plain Allow without always or once', 'Allow', card(button('Allow'), button('Deny'))],
    ['Traditional Chinese falls back to allow this time', '允許這次', card(button('允許這次'), button('拒絕'))],
    ['Waiting card without controls has nothing to click', null, card(heading('Waiting for your input'))],
    ['Expired disabled card has nothing to click', null, node('message-content', {}, '',
        inlineV2Card({ disabled: 'true', 'aria-disabled': 'true' }),
    )],
    ['Unrelated Allow-named control is ignored', null, node('button', { 'aria-label': 'Allow notifications' })],
    ['Allow and Deny in separate regions are ignored', null, node('main', {}, '', wrap(button('Allow')), wrap(button('Deny')))],
];
for (const [name, expected, region] of allowFixtures) {
    assert.equal(allowLabel(region), expected, name);
}

const tail = 'x'.repeat(240);
const before = `earlier text 1${tail}`;
const after = `earlier text 2${tail}`;
assert.equal(before.length, after.length);
assert.equal(before.slice(-240), after.slice(-240));
assert.notEqual(replyFingerprint(before), replyFingerprint(after));
assert.equal(replyFingerprint(before), replyFingerprint(before));
console.log(`${fixtures.length} approval-card fixtures, ${allowFixtures.length} allow-control fixtures and full-reply fingerprint passed`);
