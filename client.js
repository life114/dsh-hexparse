/**
 * Client half of dsh-hexparse: a sidebar page with tabs for the same four
 * tools the agent calls. Data flows through the owner-only Host route
 * /api/hexparse/execute registered in index.js — one operation, two callers.
 * Locale keys are flat (the locale service does not resolve dotted paths).
 */
window.__ModuleLoader__.load({
  id: 'dsh-hexparse',
  factory(require) {
    const React = require('react');
    const { useState, useCallback } = React;
    const h = React.createElement;

    const NS = 'hexparse';
    const PANEL_ID = 'hexparse';
    const EXECUTE_URL = 'api/hexparse/execute';

    const DICT = {
      zh: {
        panel: 'Hex 解析',
        title: '十六进制与 IPv6 工具箱',
        intro: '与 agent 工具同一套实现：文本/源码 ↔ 十六进制、二进制 pattern 搜索、hexdump、IPv6 全量解析。只读计算，不写文件。',
        run: '执行',
        running: '执行中…',
        errorPrefix: '错误：',
        emptyResult: '结果将显示在这里',
        tabIpv6: 'IPv6 解析',
        tabText2hex: '文本 → hex',
        tabHex2text: 'hex → 文本',
        tabSource: '源码 → 字节',
        tabScan: 'pattern 搜索',
        tabDump: 'hexdump',
        fAddress: 'IPv6 地址（可带 %zone 与 /前缀）',
        fAddressPh: '例如 fe80::1%eth0 或 2001:db8::/64',
        fInput: '输入文本',
        fInputPh: '要转换的文字…',
        fSrcInput: '源码片段',
        fSrcPh: 'byte[] { 0x38, 0x84, 0x0C } 或 \\x38\\x84 或 38 84 0C…',
        fHexInput: '十六进制',
        fHexPh: '38 84 0C ?? 75（hex2text 不接受 ??）',
        fEncoding: '编码',
        fStyle: '输出样式',
        fPath: '文件绝对路径',
        fPathPh: 'C:\\path\\to\\file.exe',
        fPattern: 'pattern（空格分隔，?? 通配）',
        fPatternPh: '38 84 0C ?? ?? 75 0E',
        fOffset: '起始偏移（十进制）',
        fLength: '长度（字节）',
        fMaxMatches: '最大匹配数',
        fContext: '上下文（字节）',
      },
      en: {
        panel: 'Hex tools',
        title: 'Hex & IPv6 toolkit',
        intro: 'The same implementations the agent tools use: text/source ↔ hex, wildcard pattern scanning, hexdump, full IPv6 parsing. Read-only computation.',
        run: 'Run',
        running: 'Running…',
        errorPrefix: 'Error: ',
        emptyResult: 'Result appears here',
        tabIpv6: 'IPv6 parse',
        tabText2hex: 'Text → hex',
        tabHex2text: 'Hex → text',
        tabSource: 'Source → bytes',
        tabScan: 'Pattern scan',
        tabDump: 'Hexdump',
        fAddress: 'IPv6 address (optional %zone and /prefix)',
        fAddressPh: 'e.g. fe80::1%eth0 or 2001:db8::/64',
        fInput: 'Text',
        fInputPh: 'Text to convert…',
        fSrcInput: 'Source snippet',
        fSrcPh: 'byte[] { 0x38, 0x84, 0x0C } or \\x38\\x84 or 38 84 0C…',
        fHexInput: 'Hex',
        fHexPh: '38 84 0C ?? 75 (hex2text rejects ??)',
        fEncoding: 'Encoding',
        fStyle: 'Output style',
        fPath: 'Absolute file path',
        fPathPh: 'C:\\path\\to\\file.exe',
        fPattern: 'Pattern (space-separated, ?? wildcard)',
        fPatternPh: '38 84 0C ?? ?? 75 0E',
        fOffset: 'Start offset (decimal)',
        fLength: 'Length (bytes)',
        fMaxMatches: 'Max matches',
        fContext: 'Context (bytes)',
      },
    };

    // Language-neutral option captions (avoid locale lookups for these).
    const ENC = [['utf8', 'UTF-8'], ['gbk', 'GBK'], ['big5', 'Big5'], ['shift_jis', 'Shift-JIS'], ['euc_kr', 'EUC-KR'], ['utf16le', 'UTF-16LE'], ['utf16be', 'UTF-16BE'], ['latin1', 'Latin-1']];
    const STY = [['spaced', '38 84 0C'], ['compact', '38840C'], ['csharp', '0x38, 0x84'], ['js', '\\x38\\x84'], ['ida', '38h 84h'], ['csv', '56,132']];

    const TABS = [['ipv6', 'tabIpv6'], ['text2hex', 'tabText2hex'], ['hex2text', 'tabHex2text'], ['source', 'tabSource'], ['scan', 'tabScan'], ['dump', 'tabDump']];

    // Theme-safe: brand-primary is white in this theme, so never pair it with #fff text.
    const styles = {
      page: { height: '100%', overflow: 'auto', background: 'var(--dsw-alias-bg-base)', color: 'var(--dsw-alias-label-primary)' },
      inner: { maxWidth: 860, margin: '0 auto', padding: '28px 24px 48px', display: 'flex', flexDirection: 'column', gap: 16 },
      title: { fontSize: 20, fontWeight: 700 },
      intro: { fontSize: 13, color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.6 },
      tabs: { display: 'flex', flexWrap: 'wrap', gap: 6 },
      tab: (active) => ({
        padding: '6px 14px', fontSize: 13, borderRadius: 8, cursor: 'pointer',
        border: active ? '1px solid var(--dsw-alias-label-primary)' : '1px solid var(--dsw-alias-border-l1)',
        background: active ? 'var(--dsw-alias-label-primary)' : 'var(--dsw-alias-bg-layer-1)',
        color: active ? 'var(--dsw-alias-bg-base)' : 'var(--dsw-alias-label-primary)',
        fontWeight: active ? 600 : 400,
      }),
      card: { background: 'var(--dsw-alias-bg-layer-1)', border: '1px solid var(--dsw-alias-border-l1)', borderRadius: 12, padding: 16, display: 'flex', flexDirection: 'column', gap: 12 },
      label: { fontSize: 12, color: 'var(--dsw-alias-label-secondary)', marginBottom: 4, display: 'block' },
      input: { width: '100%', boxSizing: 'border-box', padding: '8px 10px', fontSize: 13, borderRadius: 8, border: '1px solid var(--dsw-alias-border-l2)', background: 'var(--dsw-alias-bg-layer-2)', color: 'var(--dsw-alias-label-primary)', outline: 'none', fontFamily: 'Consolas, monospace' },
      row: { display: 'flex', gap: 12, flexWrap: 'wrap' },
      grow: { flex: '1 1 200px' },
      button: (busy) => ({
        alignSelf: 'flex-start', padding: '8px 22px', fontSize: 13, fontWeight: 600, borderRadius: 8, border: 'none', cursor: busy ? 'default' : 'pointer',
        background: 'var(--dsw-alias-label-primary)', color: 'var(--dsw-alias-bg-base)', opacity: busy ? 0.6 : 1,
      }),
      result: {
        margin: 0, padding: 12, fontSize: 12.5, lineHeight: 1.55, whiteSpace: 'pre', overflowX: 'auto',
        maxHeight: 480, overflowY: 'auto', borderRadius: 8,
        background: 'var(--dsw-alias-bg-layer-2)', border: '1px solid var(--dsw-alias-border-l1)',
        fontFamily: 'Consolas, "Cascadia Mono", monospace',
        color: 'var(--dsw-alias-label-primary)',
      },
      error: { color: 'var(--dsw-alias-state-error-primary)' },
      hint: { color: 'var(--dsw-alias-label-secondary)' },
    };

    function Field(props) {
      return h('div', { style: styles.grow }, h('label', { style: styles.label }, props.label), props.children);
    }

    function TextField(props) {
      return h(Field, { label: props.label },
        props.multiline
          ? h('textarea', { rows: 4, style: Object.assign({}, styles.input, { resize: 'vertical' }), value: props.value, placeholder: props.placeholder, onChange: function (e) { props.onChange(e.target.value); } })
          : h('input', { type: 'text', style: styles.input, value: props.value, placeholder: props.placeholder, onChange: function (e) { props.onChange(e.target.value); } }));
    }

    function SelectField(props) {
      return h(Field, { label: props.label },
        h('select', { style: styles.input, value: props.value, onChange: function (e) { props.onChange(e.target.value); } },
          props.options.map(function (o) { return h('option', { key: o[0], value: o[0] }, o[1]); })));
    }

    function PanelIcon({ size }) {
      const s = size || 16;
      return h('svg', { viewBox: '0 0 36 36', width: s, height: s, 'aria-hidden': true, style: { display: 'block', flex: '0 0 auto' } },
        h('rect', { x: 4, y: 6, width: 28, height: 24, rx: 5, fill: 'none', stroke: 'currentColor', strokeWidth: 2.6 }),
        h('text', { x: 18, y: 23, 'text-anchor': 'middle', fontSize: 12, fontWeight: 700, fill: 'currentColor', fontFamily: 'monospace' }, '0x'));
    }

    function HexPage({ t }) {
      const [tab, setTab] = useState('ipv6');
      const [busy, setBusy] = useState(false);
      const [out, setOut] = useState(null);
      const [err, setErr] = useState(null);
      const [f, setF] = useState({
        address: '', text: '', hex: '', src: '', encoding: 'utf8', style: 'spaced',
        path: '', pattern: '', offset: '0', length: '256', maxMatches: '100', context: '16',
      });
      const set = useCallback(function (k) { return function (v) { setF(function (prev) { const n = Object.assign({}, prev); n[k] = v; return n; }); }; }, []);

      const run = useCallback(async function () {
        setBusy(true); setErr(null);
        let payload;
        try {
          if (tab === 'ipv6') payload = { tool: 'ipv6_parse', args: { address: f.address } };
          else if (tab === 'text2hex') payload = { tool: 'hex_convert', args: { direction: 'text2hex', input: f.text, encoding: f.encoding, style: f.style } };
          else if (tab === 'hex2text') payload = { tool: 'hex_convert', args: { direction: 'hex2text', input: f.hex, encoding: f.encoding } };
          else if (tab === 'source') payload = { tool: 'hex_convert', args: { direction: 'source2bytes', input: f.src } };
          else if (tab === 'scan') payload = { tool: 'pattern_scan', args: { path: f.path, pattern: f.pattern, mode: 'hex', max_matches: Number(f.maxMatches) || 100, context_bytes: Number(f.context) || 16 } };
          else payload = { tool: 'hexdump', args: { path: f.path, offset: Number(f.offset) || 0, length: Number(f.length) || 256 } };
          const resp = await fetch(EXECUTE_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (data && data.error) { setErr(String(data.error)); setOut(null); }
          else setOut(String((data && data.text) || ''));
        } catch (e) {
          setErr(String((e && e.message) || e));
          setOut(null);
        } finally {
          setBusy(false);
        }
      }, [tab, f]);

      const forms = {
        ipv6: [h(TextField, { key: 'a', label: t('fAddress'), value: f.address, onChange: set('address'), placeholder: t('fAddressPh') })],
        text2hex: [
          h(TextField, { key: 't', label: t('fInput'), value: f.text, onChange: set('text'), multiline: true, placeholder: t('fInputPh') }),
          h('div', { key: 'o', style: styles.row },
            h(SelectField, { label: t('fEncoding'), value: f.encoding, onChange: set('encoding'), options: ENC }),
            h(SelectField, { label: t('fStyle'), value: f.style, onChange: set('style'), options: STY })),
        ],
        hex2text: [
          h(TextField, { key: 'h', label: t('fHexInput'), value: f.hex, onChange: set('hex'), multiline: true, placeholder: t('fHexPh') }),
          h(SelectField, { key: 'e', label: t('fEncoding'), value: f.encoding, onChange: set('encoding'), options: ENC }),
        ],
        source: [h(TextField, { key: 's', label: t('fSrcInput'), value: f.src, onChange: set('src'), multiline: true, placeholder: t('fSrcPh') })],
        scan: [
          h(TextField, { key: 'p', label: t('fPath'), value: f.path, onChange: set('path'), placeholder: t('fPathPh') }),
          h(TextField, { key: 'q', label: t('fPattern'), value: f.pattern, onChange: set('pattern'), placeholder: t('fPatternPh') }),
          h('div', { key: 'o', style: styles.row },
            h(TextField, { label: t('fMaxMatches'), value: f.maxMatches, onChange: set('maxMatches') }),
            h(TextField, { label: t('fContext'), value: f.context, onChange: set('context') })),
        ],
        dump: [
          h(TextField, { key: 'p', label: t('fPath'), value: f.path, onChange: set('path'), placeholder: t('fPathPh') }),
          h('div', { key: 'o', style: styles.row },
            h(TextField, { label: t('fOffset'), value: f.offset, onChange: set('offset') }),
            h(TextField, { label: t('fLength'), value: f.length, onChange: set('length') })),
        ],
      };

      return h('div', { style: styles.page }, h('div', { style: styles.inner },
        h('div', { style: styles.title }, t('title')),
        h('div', { style: styles.intro }, t('intro')),
        h('div', { style: styles.tabs }, TABS.map(function (pair) {
          return h('button', {
            key: pair[0], style: styles.tab(tab === pair[0]),
            onClick: function () { setTab(pair[0]); setOut(null); setErr(null); },
          }, t(pair[1]));
        })),
        h('div', { style: styles.card },
          ...forms[tab],
          h('button', { style: styles.button(busy), disabled: busy, onClick: run }, busy ? t('running') : t('run'))),
        err !== null
          ? h('pre', { style: Object.assign({}, styles.result, styles.error) }, t('errorPrefix') + err)
          : h('pre', { style: styles.result }, out === null ? h('span', { style: styles.hint }, t('emptyResult')) : out),
      ));
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(function () { return ctx.locale.register(NS, DICT); }, 'hexparse: dictionaries');
        const t = ctx.locale.bind(NS);
        ctx.slots.inject('main', function () { return ctx.slots.register({
          name: 'main', key: PANEL_ID, locale: NS, inject: function () { return { t }; },
        }, HexPage); });
        ctx.slots.inject('sidebar.panellist', function () { return ctx.slots.register({
          name: 'sidebar.panellist', id: PANEL_ID, order: 30, label: function () { return t('panel'); }, locale: NS,
        }, PanelIcon); });
      },
    };
  },
});
