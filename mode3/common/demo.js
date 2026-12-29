// Mode 3 데모 공통 동작 — 설계 2026-09-24-mode3-demo-ux-design.md §1·§2·§3. 전역 스크립트. strings.js 뒤에 로드.
(function () {
  const S = window.DemoStrings;
  const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch { /* 사생활 모드 등 */ } } };
  const D = {
    lang: S.langs.includes(store.get('mode3.lang')) ? store.get('mode3.lang') : 'ko',
    expert: false,   // 2026-11-05: 전문가 보기 스위치 제거 — .expert 요소는 늘 숨김(DOM 에는 남는다)
    page: null, lastGuide: null,
    // split/join 으로 갈아 끼운다 — replace 의 치환 문자열은 $&·$' 같은 패턴을 해석해, 값에 $ 가 든 오류 메시지가
    // 문구를 망가뜨린다(문구 값에 든 {키} 는 그대로 두고 값만 넣어야 한다).
    t(key, vars = {}) { const e = S.ui[key]; let s = e ? S.text(e, D.lang) : key; for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v)); return s; },
    term(name) { const e = S.terms[name]; if (!e) return name; return S.wrapper ? S.wrapperText(e[D.lang], D.lang) : e[D.lang]; },
    verdictText(key) { const e = S.verdicts[key]; return e ? S.text(e, D.lang) : key; },
    reason(code) { const r = S.reasons[code]; return r ? S.reasonText(r, D.lang) : null; },
    /** relay_gas 의 요약 한 줄(셀프 피드백 4차 O11): 서비스 답의 detail 로 세 까닭을 가른다 — StaleRegistryRoot(등록부가 다시 바뀜)·'gas N > cap M'(가스 상한)·그 밖(체인이 추정에 답하지 못함). */
    relayGasSummary(detail) {
      const d = String(detail ?? ''), k = d === 'StaleRegistryRoot' ? 'relay_gas_why_stale' : /^gas [0-9]+ > cap [0-9]+$/.test(d) ? 'relay_gas_why_cap' : 'relay_gas_why_chain';
      return [D.reason('relay_gas')?.title, D.t(k)].filter(Boolean).join(' — ');
    },
    /** 지갑 모드(2026-11-18 사용자 요청): passkey-web 이면 화면에서 "스냅" 을 빼고 지갑 자리를 "zk 클라이언트" 라 부른다(strings.js noSnap).
     *  값은 <html data-wallet-kind> 와 localStorage 에 남긴다 — 다음에 열 때는 처음부터 맞게 그린다. */
    setWalletKind(kind) {
      const raw = typeof kind === 'string' ? kind : '';
      // zkwrapper(2026-11-20 스펙 zkwrapper): 지갑은 passkey-web 과 같은 브라우저 클라이언트다 — 화면 규칙(<html data-wallet-kind>)은 passkey-web 것을 그대로 쓰고,
      // "별도 IdP 가 없다" 는 것만 따로 표시한다(<html data-wrapper>, strings.js wrapper — 낱말 바꾸기 규칙이 달라진다 — 화면의 이름은 zkIdP 다, 2026-11-30).
      const wrap = raw === 'zkwrapper', k = wrap ? 'passkey-web' : raw;
      document.documentElement.dataset.walletKind = k; store.set('mode3.walletKind', raw);
      if (wrap) document.documentElement.dataset.wrapper = '1'; else delete document.documentElement.dataset.wrapper;
      const on = k === 'passkey-web'; if (S.noSnap === on && Boolean(S.wrapper) === wrap) return;
      S.noSnap = on; S.wrapper = wrap; D.applyI18n(); D.rerenderVerdicts();
    },
    /** 서비스의 옷(2026-12-29 사용자 지시 — zkTWO 는 특수 암 검진 센터): 서비스 화면(/ · /admin)이 자기 등록 이름과 방식을 알았을 때 부른다. zkIdP 방식일 때만 옷을 입는다(strings.js services) —
     *  표시는 <html data-service-theme>. 옷이 바뀌었으면 사전이 채우는 글과 결과 칸을 다시 그리고 true 를 돌려준다(스크립트가 만든 글은 부른 쪽이 다시 그린다). */
    setServiceTheme(name, wrapper) {
      const theme = wrapper ? S.themeOf(name) : null, on = theme === 'clinic';
      if (theme) document.documentElement.dataset.serviceTheme = theme; else delete document.documentElement.dataset.serviceTheme;
      if (Boolean(S.clinic) === on) return false;
      S.clinic = on; D.applyI18n(); D.rerenderVerdicts(); return true;
    },
    /** 서비스의 업종(이름표 옆 — "특수 암 검진 센터")과 기록에 적는 이름("zkTWO(특수 암 검진 센터)"). 업종을 모르는 이름은 null · 이름 그대로. */
    serviceKind(name) { return S.kindOf(name, D.lang); },
    serviceLabel(name) { return S.serviceLabel(name, D.lang); },
    /** 다른 오리진의 화면(승인 창·/user)이 어느 서비스의 일인지 알 때 그 서비스의 말로 한 문장을 낸다 — zkTWO 의 거래는 "결제", zkONE 의 거래는 "출금". */
    tFor(service, key, vars = {}) { const was = S.clinic; S.clinic = Boolean(S.wrapper) && S.themeOf(service) === 'clinic'; try { return D.t(key, vars); } finally { S.clinic = was; } },
    setLang(l) { if (!S.langs.includes(l)) return; D.lang = l; store.set('mode3.lang', l); document.documentElement.lang = l; D.applyI18n(); D.rerenderVerdicts(); D.tour.syncSwitch(); if (D.tour.enabled && D.tour.lastEval) D.tour.evaluate(D.tour.lastEval); else if (D.lastGuide) D.guide(D.lastGuide); if (D.stack.state) D.stack.renderDots(); },
    // 토글을 페이지가 직접 부를 수도 있으므로(안내 바의 체크박스만이 아니다) 체크 상태를 여기서 맞춘다.
    // applyI18n 을 함께 부른다 — data-term 라벨은 term() 이 전문가 여부로 원래 기호를 덧붙이므로(설계 §3.1),
    // 여기서 다시 그리지 않으면 토글 뒤에도 옛 표기가 남는다(껐는데 기호가 보이는 등).
    setExpert() { /* 2026-11-05: 전문가 보기 제거 — 호환용 빈 함수 */ },
    applyI18n() {
      document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = D.t(el.dataset.i18n); }); document.querySelectorAll('[data-term]').forEach((el) => { el.textContent = D.term(el.dataset.term); });
      // title·aria-label(2026-11-30): data-i18n-title 을 읽는 코드가 없어 HTML 의 기본 글자로 굳어 있었다(영어 전환도 안 됐다)
      document.querySelectorAll('[data-i18n-title]').forEach((el) => { const v = D.t(el.dataset.i18nTitle); if (v && v !== el.dataset.i18nTitle) { el.title = v; el.setAttribute('aria-label', v); } });
    },
    // ---- 공용 형식(2026-11-30 세부 점검: 화면마다 따로 줄이고 따로 바꿔 같은 값이 다르게 보였다) ----
    /** 긴 값 줄이기 — 주소(0x…)는 앞 6…뒤 4, 그 밖(해시·10진 값)은 앞 10…뒤 8. 짧으면 그대로. 전체 값은 부르는 쪽이 title 에 둔다. */
    short(v) { const s = String(v ?? ''); if (/^0x[0-9a-fA-F]{40}$/.test(s)) return `${s.slice(0, 6)}…${s.slice(-4)}`; return s.length > 22 ? `${s.slice(0, 10)}…${s.slice(-8)}` : s; },
    /** 시각(ISO·ms) → 날짜+시각(화면의 언어로). 빈 값은 '', 시각이 아니면 그대로. */
    fmtAt(at) { if (at === null || at === undefined || at === '') return ''; const t = new Date(at); return Number.isNaN(t.getTime()) ? String(at) : t.toLocaleString(D.lang === 'en' ? 'en-US' : 'ko-KR'); },
    /** 클립보드에 복사하고 버튼 글자를 잠깐 "복사됨" 으로 — 화면마다 따로 있던 같은 함수(4벌)를 하나로(2026-11-30). 빈 값은 아무것도 하지 않는다. */
    async copyText(text, btn) {
      if (!text) return;
      try { await navigator.clipboard.writeText(text); }
      catch { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } finally { ta.remove(); } }
      if (!btn) return;
      const prev = btn.textContent; btn.textContent = (S.ui.rp_copied ? D.t('rp_copied') : null) || '복사됨'; btn.classList.add('copied');
      setTimeout(() => { btn.textContent = prev; btn.classList.remove('copied'); }, 1200);
    },
    /** wei(10진 문자열) → ETH 글자(뒤의 0 은 뗀다). 숫자가 아니면 그대로. */
    weiToEth(v) { const s = String(v ?? ''); if (!/^[0-9]+$/.test(s)) return s; const w = BigInt(s), i = w / 10n ** 18n, f = (w % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, ''); return f ? `${i}.${f}` : `${i}`; },
    /** tour:false 면 체험 모드를 아예 켜지 않는다(승인 팝업 — 설계 2026-09-25 §3.1). */
    /** 결과 칸은 내용이 바뀔 때 화면 낭독기가 읽게 한다(2026-12-28 사용성 점검 — 눌러도 결과가 들리지 않았다). role=status 는 "바뀌면 차례를 기다려 읽는다" 는 표시다. */
    live(el) { if (el && !el.hasAttribute('role')) el.setAttribute('role', 'status'); },
    init({ page, tour = true }) {
      S.page = page ?? null;   // 2026-11-24: zkWrapper 용어(strings.js wrapperText)의 "사용자 화면" 판단에 쓴다
      // 낭독 영역은 글이 들어오기 전부터 표시돼 있어야 첫 결과도 읽힌다 — 화면이 뜰 때 결과 칸(#…Verdict · #verdict · 비밀번호 화면의 결과)에 달아 둔다
      document.querySelectorAll('[id$="Verdict"], #verdict, .gate-verdict').forEach(D.live);
      D.page = page;
      // 지갑 모드(2026-11-18): 지난번에 본 값으로 먼저 그리고, 이 서버의 상태 응답으로 고친다 — 지갑 서버는 자기 secrets, zkIdP·서비스는 기동 때 받은
      // MODE3_WALLET_KIND(walletKind). 로드 시점이 아니라 여기서 한다(이 파일은 로드할 때 document·네트워크를 만지지 않는다 — tests/test_mode3_stack_judge.js).
      D.setWalletKind(store.get('mode3.walletKind') ?? '');
      // 속성 도구(page 'attr')는 정적 자원 말고는 아무것도 부르지 않는다(tests/test_mode3_browser.mjs) — 지난 값과 리셋 표시 파일(reset.json 의 walletKind, attr_page.js)로만 안다.
      if (page !== 'attr') fetch('/mode3/health', { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null)).then((h) => { if (h) D.setWalletKind(h.wrapper === true ? 'zkwrapper' : h.role === 'wallet' ? h.secrets : (h.walletKind ?? '')); }).catch(() => { /* 상태를 못 읽으면 지난 값 그대로 */ });
      // 2026-11-04: 안내 바(#demoBar)는 그리지 않고 숨긴다(사용자 요청 — 11-03 에 도구 둘만 남겼던 것도 뺀다). 마크업은 페이지에 그대로 두어
      // guide()·stack.renderDots() 등 바를 찾는 코드가 지금처럼 조용히 끝나게 한다. 언어는 URL 로 바꾼다: ?lang=ko|en — 값은
      // localStorage 에 남아 다음 열기에도 유지된다. (전문가 보기 ?expert= 는 2026-11-05 에 없앴다 — 화면은 하나다.)
      try {
        const q = new URLSearchParams(location.search);
        const ql = q.get('lang'); if (ql && S.langs.includes(ql)) { D.lang = ql; store.set('mode3.lang', ql); }
      } catch { /* URL 파싱 실패는 무시 — 저장값으로 간다 */ }
      document.documentElement.lang = D.lang;
      const bar = document.getElementById('demoBar'); if (bar) { bar.innerHTML = ''; bar.hidden = true; }
      D.applyI18n(); D.guide({ done: [], current: null, hint: null, links: {} });
      // 체험 모드(D.tour)는 2026-11-03 부터 켜지 않는다 — init() 을 부르지 않으면 enabled 가 false 로 남아 잠금·말풍선·카드가 모두 빈 동작이다.
      void tour;
    },
    /** 다른 당사자 링크에 체험 모드를 나른다 — 오리진마다 저장소가 다르다(설계 §3.1). 쿼리·해시가 이미 있어도 망가지지 않게 붙인다. */
    withTour(url) {
      if (!url || !D.tour.enabled) return url;
      const [before, hash = ''] = String(url).split('#');
      return `${before}${before.includes('?') ? '&' : '?'}tour=1${hash ? '#' + hash : ''}`;
    },
    guide(g) {
      D.lastGuide = g; const bar = document.getElementById('demoBar'); if (!bar) return;
      const lt = bar.querySelector('#langToggle'); if (lt) lt.textContent = D.t('toggle_lang');
      // 2026-11-03: 단계 칩·다음 할 일·링크는 그리지 않는다(위 init 주석). 아래 코드는 바에 .bar-steps 가 없으면 바로 끝난다.
      const stepsEl = bar.querySelector('.bar-steps'); if (!stepsEl) return; stepsEl.innerHTML = '';
      S.steps.forEach((s, i) => {
        const el = document.createElement('div'); const mine = s.where.includes(D.page);
        el.className = 'step' + (g.done?.includes(s.key) ? ' done' : '') + (g.current === s.key ? ' current' : '') + (mine ? '' : ' elsewhere');
        el.title = s[D.lang].hint; el.innerHTML = `<span class="n">${i + 1}</span><span class="label"></span>`; el.querySelector('.label').textContent = s[D.lang].title; stepsEl.appendChild(el);
      });
      const next = bar.querySelector('.bar-next'); next.innerHTML = '';
      const seen = new Set();   // 이미 붙인 링크 — URL 을 CSS 선택자에 끼워 넣지 않는다(따옴표가 든 URL 이면 선택자가 깨진다)
      const cur = S.steps.find((s) => s.key === g.current);
      if (cur) {
        const p = document.createElement('p'); p.className = 'hint'; p.textContent = cur[D.lang].hint; next.appendChild(p);
        // login2(U6): where 가 'rp' 하나뿐이라 일반 규칙(cur.where.includes(D.page))은 첫 RP 도 "내 차례"로 오판한다 —
        // 두 번째 RP 가 아니면 'rp2'(다른 창) 취급한다(D.tour.secondRp, RP 페이지가 evaluate() 로 알려 준 값).
        const whereKey = (cur.key === 'login2' && D.page === 'rp' && !D.tour.secondRp) ? 'rp2' : (cur.where.includes(D.page) ? D.page : cur.where[0]);
        const q = document.createElement('p'); q.className = 'next';
        q.textContent = D.t('bar_next', { where: D.t(`where_${whereKey}`), what: D.t(g.hint || `hint_${cur.key}`) }); next.appendChild(q);
        // 이 페이지에서 끝나는 단계가 아니면 "다른 창에서 진행"을 함께 보인다(설계 §2.1).
        if (whereKey !== D.page) { const b = document.createElement('span'); b.className = 'badge muted'; b.textContent = D.t('bar_other_window'); next.appendChild(b); }
        if (whereKey !== D.page && g.links?.[whereKey]) { const a = document.createElement('a'); a.className = 'btn'; a.href = D.withTour(g.links[whereKey]); a.target = '_blank'; a.rel = 'noopener'; a.textContent = D.t(`go_${whereKey}`); next.appendChild(a); seen.add(a.href); }
      }
      for (const [k, url] of Object.entries(g.links || {})) { if (k === D.page || !url) continue; const a = document.createElement('a'); a.className = 'btn-ghost'; a.href = D.withTour(url); if (seen.has(a.href)) continue; a.target = '_blank'; a.rel = 'noopener'; a.textContent = D.t(`go_${k}`); next.appendChild(a); seen.add(a.href); }
      // 안내 바의 높이가 바뀌면 그 아래 요소가 밀린다 — 말풍선을 다시 앉힌다(설계 §3.4).
      D.tour.place(true);
    },
    /**
     * 결과 카드. args 는 인자 객체이거나 — 사전을 읽어 만드는 값이면 — 그것을 돌려주는 함수다. 인자를 요소에 붙여 두고
     * 언어·전문가가 바뀌면 같은 인자로 다시 그린다(사전은 그릴 때 읽으므로 번역이 카드에도 반영된다).
     */
    verdict(el, args) { el.__verdictArgs = args; D.renderVerdict(el, typeof args === 'function' ? args() : args); },
    /** 인자를 들고 있는 결과 카드를 전부 다시 그린다 — 페이지가 따로 기억할 필요가 없다. */
    rerenderVerdicts() { document.querySelectorAll('.verdict').forEach((el) => { if (el.__verdictArgs) D.verdict(el, el.__verdictArgs); }); },
    renderVerdict(el, { ok, title, summary, reason, detail, pending, brief, link, note }) {
      // 페이지가 붙여 둔 다른 클래스(레이아웃·browser 테스트가 잡는 것)를 지우지 않는다 — 판정 클래스만 갈아 끼운다.
      el.innerHTML = ''; el.classList.add('verdict'); el.classList.remove('ok', 'bad', 'pending'); el.classList.add(pending ? 'pending' : ok ? 'ok' : 'bad');
      D.live(el);   // 스크립트가 만든 결과 칸(화면이 뜰 때 없던 것)
      const badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = pending ? '…' : ok ? '✓' : '✕'; el.appendChild(badge);
      const h = document.createElement('strong'); h.textContent = S.verdicts[title] ? D.verdictText(title) : (title ?? ''); el.appendChild(h);
      const r = reason ? D.reason(reason) : null;
      // brief(2026-11-13 화면 리뷰): 입력 검증처럼 뻔한 실패는 사유의 제목과 조치를 한 줄로 — 원인 줄을 따로 두지 않는다.
      const oneLine = Boolean(brief && r && !ok && !summary);
      if (summary || r) { const p = document.createElement('p'); p.className = 'summary'; p.textContent = summary ?? (oneLine ? `${r.title} — ${r.action}` : r.title); el.appendChild(p); }
      // link(2026-12-07 세션 끝내기 결과): { label, text, title, href } 한 줄 — 거래 해시처럼 긴 값은 줄인 글자(text)와 전체(title). href 가 http:·https: 주소면 새 탭 링크,
      // 아니면(없거나 다른 스킴 — 2026-12-08) 글자만.
      if (link?.text) {
        const p = document.createElement('p'); p.className = 'summary verdict-link';
        if (link.label) p.append(`${link.label} `);
        const web = typeof link.href === 'string' && /^https?:/i.test(link.href);
        const a = document.createElement(web ? 'a' : 'code'); a.textContent = link.text; if (link.title) a.title = link.title;
        if (web) { a.href = link.href; a.target = '_blank'; a.rel = 'noopener'; }
        p.append(a); el.appendChild(p);
      }
      if (r && !ok && !oneLine) { const c = document.createElement('p'); c.className = 'cause'; c.textContent = r.cause; el.appendChild(c); const a = document.createElement('p'); a.className = 'action'; a.textContent = r.action; el.appendChild(a); }
      // note(2026-12-21 셀프 피드백 4차 O2): 결과 칸 밖에서 확인하는 방법 한 줄(예: 탐색기에서는 성공으로 보이는 거래의 실패를 어디서 보는가)
      if (note) { const n = document.createElement('p'); n.className = 'note muted'; n.textContent = note; el.appendChild(n); }
      // 2026-11-05: 사유 코드·원문(detail)은 화면에 싣지 않는다(전문가 보기가 없어졌다) — 디버깅용으로 콘솔에만 남긴다.
      if (!ok && !pending && (reason || detail !== undefined)) { try { console.debug('[verdict]', title, reason ?? '', detail ?? ''); } catch { /* 콘솔 없음 */ } }
    },
    /** 관리자 비밀번호 화면(2026-11-05, 사용자 요청). el 은 게이트 카드(.gate-form·.gate-pwd·.gate-verdict 포함). body.admin-locked 가 켜진 동안
     *  main 의 다른 카드는 CSS 로 숨는다. verify(pwd) 는 true 또는 실패 제목의 verdict 키(admin_gate_bad 등)를 돌려준다. 맞은 비밀번호는 sessionStorage(key)에만 두어
     *  새로고침은 넘기고 탭을 닫으면 다시 묻는다. 돌려주는 lock() 은 로그아웃 버튼이 부른다. */
    gate({ el, key, verify, onUnlock, onLock }) {
      const q = (sel) => el.querySelector(sel);
      const kept = () => { try { return sessionStorage.getItem(key); } catch { return null; } };
      const keep = (v) => { try { if (v === null) sessionStorage.removeItem(key); else sessionStorage.setItem(key, v); } catch { /* 사생활 모드 등 */ } };
      const lock = () => { keep(null); document.body.classList.add('admin-locked'); el.hidden = false; q('.gate-pwd').value = ''; q('.gate-verdict').innerHTML = ''; onLock?.(); q('.gate-pwd').focus(); };
      const unlock = (pwd) => { keep(pwd); document.body.classList.remove('admin-locked'); el.hidden = true; onUnlock(pwd); };
      async function attempt(pwd, { silent = false } = {}) {
        const v = q('.gate-verdict');
        if (!pwd) { if (!silent) D.verdict(v, { ok: false, title: 'admin_gate_bad' }); return; }
        if (!silent) D.verdict(v, { pending: true, title: D.t('working') });
        let r; try { r = await verify(pwd); } catch { r = 'admin_gate_unavailable'; }
        if (r === true) { clearTimeout(retryTimer); v.innerHTML = ''; unlock(pwd); return; }
        // 새로 고칠 때의 조용한 확인(2026-12-20 판정 S16): "비밀번호가 틀림" 일 때만 저장한 비밀번호를 지운다. 닿지 못함·꺼짐이면 남기고 그 까닭을 보이며 5초 뒤 다시 확인한다
        // (서버가 돌아오면 다시 넣지 않아도 열린다 — 그전에는 말없이 지우고 잠갔다). 그사이 저장값이 바뀌었거나(로그아웃·다른 비밀번호) 열렸으면 다시 확인하지 않는다
        if (silent && r === 'admin_gate_bad') { keep(null); v.innerHTML = ''; return; }
        if (silent) {
          D.verdict(v, { ok: false, title: typeof r === 'string' ? r : 'admin_gate_unavailable', summary: D.t('gate_kept_retry') });
          clearTimeout(retryTimer); retryTimer = setTimeout(() => { if (kept() === pwd && document.body.classList.contains('admin-locked')) attempt(pwd, { silent: true }); }, 5000);
          return;
        }
        D.verdict(v, { ok: false, title: typeof r === 'string' ? r : 'admin_gate_unavailable' });
      }
      let retryTimer = null;
      q('.gate-form').addEventListener('submit', (e) => { e.preventDefault(); attempt(q('.gate-pwd').value); });
      document.body.classList.add('admin-locked'); el.hidden = false;
      const k = kept(); if (k) attempt(k, { silent: true }); else q('.gate-pwd').focus();
      return { lock };
    },
    confirmDanger(key, vars) { return window.confirm(D.t(key, vars)); },
    /** 낱말 풀이(2026-12-28 사용성 점검 — 사용자 화면에 PPID·등록부·자격증명·세션 키·nonce 가 풀이 없이 나왔다): zkIdP 방식의 서비스 화면과 /user 가 바닥에 두는 접힌 목록을 el(<details>)에 그린다.
     *  낱말·풀이·순서는 사전(glossary · ui 의 gloss_<이름>_t·_d)에서 — 요소에 data-i18n 을 달아 두므로 언어를 바꾸면 applyI18n 이 다시 쓴다. 두 번 부르면 아무것도 하지 않는다. */
    glossary(el) {
      if (!el || el.dataset.drawn || !(S.glossary ?? []).length) return;
      const put = (tag, key) => { const e = document.createElement(tag); e.dataset.i18n = key; e.textContent = D.t(key); return e; };
      const dl = document.createElement('dl');
      for (const id of S.glossary) dl.append(put('dt', `gloss_${id}_t`), put('dd', `gloss_${id}_d`));
      el.replaceChildren(put('summary', 'gloss_title'), dl); el.dataset.drawn = '1'; el.hidden = false;
    },
    /** 창(모달)의 초점(2026-12-28 사용성 점검 — 창을 열어도 초점이 창 밖에 남고 Tab 이 창 뒤의 화면으로 갔다). 창을 보인 직후에 부른다: 초점을 창 안(first, 없으면 첫 칸)으로 옮기고,
     *  Tab·Shift+Tab 이 창 안에서 돌게 하고, Esc 에 onEscape 를 부른다. 돌려주는 함수는 창을 닫을 때 부른다 — 열기 전에 초점이 있던 요소가 문서에 남아 있으면 그리로 돌려준다. */
    modalFocus(backdrop, { onEscape = null, first = null } = {}) {
      const opener = document.activeElement;
      const stops = () => [...backdrop.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex]')].filter((e) => !e.disabled && e.tabIndex >= 0 && e.checkVisibility?.() !== false);
      const onKey = (ev) => {
        if (ev.key === 'Escape' && onEscape) { ev.preventDefault(); onEscape(); return; }
        if (ev.key !== 'Tab') return;
        const list = stops(), i = list.indexOf(document.activeElement);
        if (!list.length) { ev.preventDefault(); return; }
        if (ev.shiftKey ? i <= 0 : i < 0 || i === list.length - 1) { ev.preventDefault(); list[ev.shiftKey ? list.length - 1 : 0].focus(); }
      };
      document.addEventListener('keydown', onKey, true);
      (first && first.checkVisibility?.() !== false && !first.disabled ? first : stops()[0])?.focus();
      return () => { document.removeEventListener('keydown', onKey, true); if (opener && opener !== document.body && opener.isConnected) opener.focus(); };
    },
    /**
     * 상태 패널(설계 2026-09-25 §2). cfg = { self:'aa'|'rp'|'wallet', urls:{ aa, rp, wallet } }.
     * 주소를 나중에 알게 되면(rp_info·health 응답) 같은 인자 모양으로 다시 부른다 — 주소만 합쳐지고 폴링은 한 번만 건다.
     * 자기 서버는 상대 주소 없이 '/mode3/health' 로 부른다(CORS 를 타지 않는다).
     */
    stack(cfg) {
      const st = D.stack.ensure();
      Object.assign(st.urls, cfg?.urls || {});
      if (cfg?.self) st.self = cfg.self;
      if (!st.timer) {
        const tick = () => { D.stack.poll(); };
        // 탭이 숨겨지면 읽지 않고, 다시 보이면 즉시 한 번 읽는다(설계 §2.3).
        st.timer = setInterval(() => { if (!document.hidden) tick(); }, 5000);
        document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
        // 패널 밖 클릭·Esc 로 닫는다. 점 자체의 클릭은 점 쪽에서 막는다(토글이 곧바로 되돌려지지 않게).
        document.addEventListener('click', (ev) => { if (!st.open) return; if (ev.target?.closest?.('#stackPanel, .stack-dots')) return; st.open = false; D.stack.renderDots(); });
        document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && st.open) { st.open = false; D.stack.renderDots(); } });
        tick();
      }
      D.stack.renderDots();
    },
    /**
     * 체험 모드(설계 2026-09-25 §3). 켜면 단계 순서대로만 진행되도록 앞 3단계 버튼을 잠그고, 지금 눌러야 할 곳에
     * 말풍선 하나를 붙인다. 기본은 꺼짐이고, 꺼지면 잠금·말풍선이 사라지고 버튼은 페이지의 원래 규칙으로 돌아간다.
     * 단계 판정은 서버 사실(Demo.stack 의 health)과 페이지 메모리(progress)를 합쳐 여기 한 곳에서 한다.
     */
    tour: {
      // secondRp: login2 단계(두 번째 RP 로그인, U6) 전용 — RP 페이지가 evaluate() 호출마다 "나는 지갑이 아는
      // rpOrigins 의 두 번째 RP 인가"를 넘겨준다. where 가 'rp' 하나뿐이라 일반 규칙(cur.where.includes(D.page))만으로는
      // 첫 RP 와 두 번째 RP 를 가르지 못해, 이 값만 따로 기억해 둔다(설계: 아래 guide/renderOverlay/renderCard).
      enabled: false, locks: [], lastEval: null, lastRender: null, anchor: null, mode: 'below', epochRose: false, openingsDrained: false, started: false, secondRp: false,
      // 2026-10-15: 페이지가 앵커 id 를 바꿔치기할 수 있는 작은 훅(예: 로그인 모달이 열려 있으면 loginBtn 대신
      // 모달 안의 idpLoginBtn 을 가리킨다). 기본은 아무것도 바꾸지 않는다(null).
      anchorOverride: null,
      init() {
        if (D.tour.started) return;
        D.tour.started = true;
        // ?tour=1|0 은 다른 당사자 창에서 건너온 신호다 — 자기 저장소에 새기고 주소창에서는 지운다(설계 §3.1).
        const q = new URLSearchParams(location.search), v = q.get('tour');
        if (v === '1' || v === '0') {
          store.set('mode3.tour', v === '1' ? '1' : '');
          q.delete('tour');
          const qs = q.toString();
          history.replaceState(null, '', location.pathname + (qs ? `?${qs}` : '') + location.hash);
        }
        D.tour.enabled = store.get('mode3.tour') === '1';
        const tools = document.querySelector('#demoBar .bar-tools');
        if (tools && !tools.querySelector('#tourToggle')) {
          const l = document.createElement('label'); l.className = 'switch';
          l.innerHTML = '<input type="checkbox" id="tourToggle"> <span data-i18n="tour_on"></span>';   // 값이 섞이지 않는 고정 틀
          tools.prepend(l);
          const cb = l.querySelector('input');
          cb.checked = D.tour.enabled;
          cb.addEventListener('change', () => D.tour.set(cb.checked));
          D.applyI18n();
        }
        D.tour.syncSwitch();
        // 서버 사실이 바뀌면 다시 판정한다. 폐기 게시(epoch 증가)와 개봉 처리(대기 0)는 지나가는 사건이라 여기서 붙잡아 둔다.
        let prevAa = null;                     // 마지막으로 읽힌 aa 응답(못 읽은 회차는 건너뛴다 — 비교 기준을 잃지 않게)
        D.stack.onChange((cur) => {
          if (cur.aa) {
            if (prevAa) {
              if (Number(prevAa.epoch) < Number(cur.aa.epoch)) D.tour.epochRose = true;
              if (prevAa.pendingOpenings > 0 && cur.aa.pendingOpenings === 0) D.tour.openingsDrained = true;
            }
            prevAa = cur.aa;
          }
          // 페이지의 renderGuide 로 되돌려 준다 — 체험 모드가 꺼져 있으면 그 페이지의 1차 규칙이 안내를 그린다.
          if (D.tour.lastRender) D.tour.lastRender();
          else if (D.tour.lastEval) D.tour.evaluate(D.tour.lastEval);
        });
        addEventListener('scroll', () => D.tour.place(), { passive: true });
        addEventListener('resize', () => D.tour.place(true));
      },
      set(on) {
        D.tour.enabled = !!on; store.set('mode3.tour', on ? '1' : '');
        const cb = document.getElementById('tourToggle'); if (cb) cb.checked = D.tour.enabled;
        D.tour.syncSwitch();
        D.tour.refresh();
      },
      /** 페이지가 자기 renderGuide 를 걸어 둔다 — 스위치를 켜고 끌 때 그 페이지의 규칙으로 안내를 다시 그린다(설계 §3.1). */
      onToggle(fn) { if (typeof fn === 'function') D.tour.lastRender = fn; },
      /** 안내·잠금·오버레이를 지금 상태에 맞춘다. 꺼져 있으면 페이지의 1차 규칙이 안내를 그리고 잠금·말풍선은 사라진다. */
      refresh() {
        if (D.tour.lastRender) D.tour.lastRender();
        else if (D.tour.lastEval) D.tour.evaluate(D.tour.lastEval);
        D.tour.applyLocks();
        const g = D.lastGuide;
        D.tour.renderOverlay(D.tour.enabled ? (g?.current ?? null) : null, !!g && (g.done?.length ?? 0) === S.steps.length, g?.links);
      },
      /** 스위치에 지금 무엇을 하게 되는지 붙인다(켜져 있으면 "끄면 …"). */
      syncSwitch() { const cb = document.getElementById('tourToggle'); if (cb?.parentElement) cb.parentElement.title = D.t(D.tour.enabled ? 'tour_off' : 'tour_on'); },
      /** 페이지가 버튼의 원래 활성 규칙(otherwise)과 함께 잠금을 건다. 같은 id 는 마지막 것만 남는다. */
      lock(spec) { if (!spec?.id) return; D.tour.locks = D.tour.locks.filter((l) => l.id !== spec.id); D.tour.locks.push(spec); D.tour.applyLocks(); },
      /**
       * 설계 §3.2 판정. 서버 사실을 아직 모르면 null 을 돌려준다 — 모르는 동안에는 잠그지 않는다(막히는 것보다 열려
       * 있는 편이 안전). 두 서버를 함께 보는 조건(세션·이용·공개)은 **둘 다 모를 때만** 모름이다.
       */
      condMet(cond) {
        const l = D.stack.last; if (!l || l.at === 0) return null;
        if (cond === 'rp_approved') return l.rp ? l.rp.status === 'approved' : null;
        if (cond === 'wallet_registered') return l.wallet ? !!l.wallet.registered : null;
        // login2(U6): 지갑 health 의 rpCount(서로 다른 arid 의 세션 수) ≥ 2 — 두 RP 에 로그인했다는 서버 사실.
        if (cond === 'two_rps') return l.wallet ? Number(l.wallet.rpCount ?? 0) >= 2 : null;
        if (!l.rp && !l.wallet) return null;
        if (cond === 'has_session') return (l.wallet?.sessions ?? 0) > 0 || (l.rp?.sessions ?? 0) > 0;
        // 4·5단계는 서버의 프로세스 안 카운터로도 본다 — 관리자·계정 페이지에는 이용·공개의 페이지 메모리가 없다.
        if (cond === 'used') return (l.rp?.requests ?? 0) > 0 || (l.wallet?.txs ?? 0) > 0;
        if (cond === 'disclosed') return (l.rp?.disclosures ?? 0) > 0 || (l.wallet?.disclosedTxs ?? 0) > 0;
        return null;
      },
      /** 페이지의 renderGuide 가 부른다 — done/current 를 여기서 계산해 안내 바·잠금·말풍선을 한꺼번에 맞춘다. */
      evaluate({ progress = {}, links, secondRp } = {}) {
        D.tour.lastEval = { progress, links, secondRp };
        D.tour.secondRp = !!secondRp;    // login2(U6) 전용 — 호출 페이지가 "나는 두 번째 RP 인가"를 알려 온 값
        const l = D.stack.last, done = [];
        // 상대 서버에 닿지 못하면 health 판정은 null 이다 — 그때도 페이지가 자기 눈으로 본 사실(progress)이 있으면
        // 그 단계는 done 이다(1차의 판정 근거). 잠금은 이 값을 쓰지 않는다(설계 §3.2 "모르면 잠그지 않는다").
        // rp_create(Task 17, 2026-10-23): 생성을 직접 보는 조건은 없다(체험 모드 조건은 그대로) — 승인된 RP 가
        // 있으면 그 전에 반드시 만들어졌으므로 같은 신호로 둘 다 done 처리한다.
        if (D.tour.condMet('rp_approved') || progress.approved) done.push('rp_create', 'approve');
        if (D.tour.condMet('wallet_registered') || progress.registered) done.push('register');
        if (D.tour.condMet('has_session') || progress.login) done.push('login');
        if (progress.login2 || D.tour.condMet('two_rps')) done.push('login2');
        if (progress.used || D.tour.condMet('used')) done.push('use');
        if (progress.disclosed || D.tour.condMet('disclosed')) done.push('disclose');
        if (progress.revoked || (l?.aa?.pendingSlots ?? 0) > 0 || D.tour.epochRose) done.push('revoke');
        if (progress.opened || D.tour.openingsDrained) done.push('open');
        const order = S.steps.map((s) => s.key);
        const current = order.find((k) => !done.includes(k)) ?? null;
        const lk = links || D.lastGuide?.links || {};
        D.guide({ done, current, links: lk });
        D.tour.applyLocks();
        D.tour.renderOverlay(current, done.length === order.length, lk);
        return true;
      },
      /** 잠긴 단계는 사유 배지만 보인다 — 버튼은 **비활성화하지 않는다**(2026-10-16: 이전 단계가 안 됐어도 모든 버튼은 눌릴 수 있고,
       *  안 되는 이유는 결과 카드가 말한다). 체험 모드가 꺼져 있거나 조건을 모르면 배지도 없다. otherwise 는 호환용으로 받기만 한다. */
      applyLocks() {
        for (const { id, cond, otherwise } of D.tour.locks) {
          const el = document.getElementById(id); if (!el) continue;
          // 페이지가 처리 중이라 스스로 막아 둔 버튼은 건드리지 않는다 — 폴링이 요청 도중에 다시 열어 주면 두 번 눌린다.
          if (el.dataset.tourBusy === '1') continue;
          const met = D.tour.enabled ? D.tour.condMet(cond) : true;
          const locked = D.tour.enabled && met === false;
          el.disabled = false;
          let badge = el.parentElement?.querySelector(`:scope > .tour-lock[data-for="${id}"]`) ?? null;
          if (locked) {
            if (!badge) { badge = document.createElement('span'); badge.className = 'tour-lock badge warn'; badge.dataset.for = id; el.after(badge); }
            badge.textContent = D.t(cond === 'rp_approved' ? 'tour_lock_register' : 'tour_lock_login');
          } else if (badge) badge.remove();
        }
      },
      /**
       * 말풍선 하나(#tourBubble)와, 이 페이지에 대상이 없을 때의 카드(#tourCard). 체험 모드가 꺼져 있으면 둘 다 치운다.
       * 다른 요소를 덮지 않도록 배경막은 두지 않는다 — 말풍선 자체만 화면에 얹힌다(설계 §3.4).
       */
      renderOverlay(current, allDone, links) {
        const bubble = document.getElementById('tourBubble'), card = document.getElementById('tourCard');
        if (!D.tour.enabled) { bubble?.remove(); card?.remove(); D.tour.anchor = null; return; }
        const step = S.steps.find((s) => s.key === current) ?? null;
        // login2(U6): 두 번째 RP 가 아니면 이 페이지에 대상이 없는 것으로 다룬다 — 아래 renderCard 가 "다른 창에서" 카드를 그린다.
        const hereTarget = (step?.key === 'login2' && D.page === 'rp' && !D.tour.secondRp) ? null : (step?.target?.[D.page] ?? null);
        const target0 = allDone ? null : hereTarget;
        // anchorOverride(2026-10-15): 페이지가 열어 둔 것(예: 로그인 모달)이 있으면 그 안의 요소를 대신 가리킨다.
        const targetId = (target0 && typeof D.tour.anchorOverride === 'function') ? (D.tour.anchorOverride(target0) || target0) : target0;
        let el = targetId ? document.getElementById(targetId) : null;
        if (el && el.offsetParent === null) el = null;             // 숨겨진 대상(다른 모드의 카드 등)에는 붙이지 않는다 — 화면 구석에 뜬다
        if (!el) { bubble?.remove(); D.tour.anchor = null; D.tour.renderCard(allDone, step, links); return; }
        card?.remove();
        let b = bubble;
        if (!b) { b = document.createElement('div'); b.id = 'tourBubble'; b.className = 'tour-bubble'; b.innerHTML = '<strong class="tour-title"></strong><p class="tour-body"></p>'; document.body.appendChild(b); }
        const txt = step.tour[D.lang] ?? step.tour.ko;
        b.querySelector('.tour-title').textContent = txt.title;
        b.querySelector('.tour-body').textContent = txt.body;
        D.tour.anchor = el;
        D.tour.place(true);
      },
      /** 안내 바 아래 카드 — 지금 할 일이 다른 창에 있거나(링크 포함) 8단계를 다 마쳤을 때. */
      renderCard(allDone, step, links) {
        const bar = document.getElementById('demoBar');
        if (!bar || (!allDone && !step)) { document.getElementById('tourCard')?.remove(); return; }
        let c = document.getElementById('tourCard');
        if (!c) { c = document.createElement('div'); c.id = 'tourCard'; c.className = 'tour-elsewhere'; bar.appendChild(c); }
        c.textContent = '';
        const title = document.createElement('strong');
        const body = document.createElement('p');
        if (allDone) { title.textContent = D.t('tour_done_title'); body.textContent = D.t('tour_done_body'); c.append(title, body); return; }
        const txt = step.tour[D.lang] ?? step.tour.ko;
        // login2(U6): where 가 'rp' 하나뿐이라 일반 규칙(자기 페이지가 아닌 첫 당사자)으로는 "두 번째 RP"를 못 고른다 — 고정값 'rp2'.
        // 그 밖에는 대상이 정해진 당사자 중 이 페이지가 아닌 첫 번째다. 링크를 모르면 문구만 남는다.
        const whereKey = step.key === 'login2' ? 'rp2' : (step.where.find((w) => w !== D.page && step.target?.[w]) ?? step.where.find((w) => w !== D.page) ?? step.where[0]);
        title.textContent = txt.title;
        body.textContent = D.t('tour_elsewhere', { where: D.t(`where_${whereKey}`) });
        c.append(title, body);
        const url = links?.[whereKey];
        if (url) { const a = document.createElement('a'); a.className = 'btn'; a.href = D.withTour(url); a.target = '_blank'; a.rel = 'noopener'; a.textContent = D.t('tour_next'); c.appendChild(a); }
      },
      /**
       * 대상 요소 바로 아래에 앉힌다(좁은 창에서는 CSS 가 전폭으로 펴므로 top 만 쓰인다). 그 자리가 누를 수 있는 것을
       * 덮으면 오른쪽(빈 폭 392px 이상)으로, 그마저 안 되면 대상이 든 카드 아래로 내린다(설계 §3.4 "클릭을 막지 않는다").
       * recheck 는 자리 판단을 다시 하라는 뜻이다 — 스크롤은 같은 자리를 따라가기만 한다(매 프레임 짚어 보지 않는다).
       */
      place(recheck = false) {
        const b = document.getElementById('tourBubble'), el = D.tour.anchor;
        if (!b || !el || !el.isConnected) return;
        const put = (top, left, side = false) => {
          b.classList.toggle('side', side);
          b.style.top = `${Math.round(top + window.scrollY)}px`;
          b.style.left = `${Math.round(left + window.scrollX)}px`;
        };
        const r = el.getBoundingClientRect();
        const card = el.closest('.card');
        const cardRect = () => card.getBoundingClientRect();
        if (!recheck) {                                   // 스크롤: 직전에 고른 자리를 그대로 따라간다
          if (D.tour.mode === 'side') put(r.top, r.right + 12, true);
          else if (D.tour.mode === 'card' && card) { const c = cardRect(); put(c.bottom + 8, c.left); }
          else put(r.bottom + 8, r.left);
          return;
        }
        D.tour.mode = 'below'; put(r.bottom + 8, r.left);
        if (!D.tour.covers(b, el)) return;
        if (window.innerWidth - r.right >= 392) {
          put(r.top, r.right + 12, true);
          if (!D.tour.covers(b, el)) { D.tour.mode = 'side'; return; }
        }
        if (card) { const c = cardRect(); put(c.bottom + 8, c.left); D.tour.mode = 'card'; return; }
        put(r.bottom + 8, r.left);                        // 옮길 데가 없으면 원래 자리
      },
      /**
       * 말풍선 자리에 눌러야 할 것이 깔려 있나. 점 몇 개를 짚는 elementFromPoint 로는 작은 버튼이 샘플 사이로 빠져나가므로
       * 보이는 조작 요소들의 사각형과 직접 겹쳐 본다(대상 자신과 안내 바는 뺀다 — 안내 바는 sticky 라 스크롤이면 늘 걸린다).
       */
      covers(b, anchor) {
        const q = b.getBoundingClientRect();
        if (q.width === 0) return false;
        for (const e of document.querySelectorAll('button, a, input, select, textarea, summary, label')) {
          if (e === anchor || anchor.contains(e) || e.contains(anchor) || b.contains(e) || e.closest('#demoBar')) continue;
          if (e.offsetParent === null || e.disabled) continue;      // 안 보이거나 못 누르는 것은 덮여도 그만이다
          const r = e.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          if (r.left < q.right && r.right > q.left && r.top < q.bottom && r.bottom > q.top) return true;
        }
        return false;
      },
    },
  };
  // ---- 상태 패널의 나머지(폴링·판정·그리기). stack() 이 함수라 여기에 붙인다. ----
  /** 판정 키 → 1차 사유 사전 코드(설계 §2.1). 서비스 비활성은 서버가 준 inactiveReason 을 그대로 쓴다. */
  const STACK_REASON = { stack_root_stale: 'root_too_old', stack_rp_pending: 'registration_pending', stack_wallet_cia_down: 'cia_unavailable' };
  const STACK_ROLES = ['aa', 'rp', 'wallet'];
  Object.assign(D.stack, {
    state: null,
    /** 상태 묶음을 만들어 둔다 — 폴링은 stack() 이 걸고, 여기서는 구독만 먼저 받을 수 있게 한다(체험 모드가 페이지보다 먼저 켜진다). */
    ensure() { return (D.stack.state ??= { urls: {}, last: { at: 0, aa: null, rp: null, wallet: null, errors: {} }, timer: null, subs: [], open: false, sig: null }); },
    /** 요청당 예산(설계 §1.3). 서버의 체인 조회 예산 1.2초보다 넉넉하고 5초 폴링보다는 짧다.
     *  AbortSignal.timeout 이 없는 브라우저면 AbortController + 타이머로 같은 일을 한다. */
    budget(ms) {
      if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) return { signal: AbortSignal.timeout(ms), done() { /* 자체 타이머 */ } };
      const c = new AbortController(); const t = setTimeout(() => c.abort(), ms);
      return { signal: c.signal, done() { clearTimeout(t); } };
    },
    /** 구독자에게 알릴지 판단하는 값 — now 와 chain.head 는 뺀다(둘 다 몇 초마다 달라져 안내·말풍선을 쉬지 않고 다시
     *  그리게 한다). 체인이 있는지 없는지(chain 이 null 인지)는 남으므로 점 색이 바뀌는 순간은 그대로 알린다.
     *  응답이 없으면 실패 종류('timeout'|'error')로 비교한다. */
    signature(last) { return JSON.stringify(STACK_ROLES.map((r) => (last[r] ? { ...last[r], now: undefined, chain: last[r].chain ? { ...last[r].chain, head: undefined } : null } : (last.errors[r] ?? null)))); },
    /** 폴링 결과가 바뀔 때 부른다(체험 모드·페이지가 주소를 알아내는 데 쓴다). 구독 해제 함수를 돌려준다. */
    onChange(fn) { if (typeof fn !== 'function') return () => {}; const st = D.stack.ensure(); st.subs.push(fn); return () => { const i = st.subs.indexOf(fn); if (i >= 0) st.subs.splice(i, 1); }; },
    async poll() {
      const st = D.stack.state; if (!st) return;
      const next = { at: Date.now(), aa: null, rp: null, wallet: null, errors: {} };
      await Promise.all(STACK_ROLES.map(async (role) => {
        const url = role === st.self ? '/mode3/health' : (st.urls[role] ? `${st.urls[role]}/mode3/health` : null);
        if (!url) return;                       // 주소를 아직 모른다 — 오류가 아니라 회색(모름)이다
        const b = D.stack.budget(3000);
        try {
          const r = await fetch(url, { signal: b.signal, cache: 'no-store' });
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          const body = await r.json();
          if (body?.role !== role) throw new Error('role');   // 다른 서버를 가리키고 있으면 초록으로 속이지 않는다
          next[role] = body;
        } catch (e) {
          // 실패는 콘솔에 남기지 않는다(설계 §2.3) — 점 색과 패널 문구로만 말한다.
          next.errors[role] = e && (e.name === 'AbortError' || e.name === 'TimeoutError') ? 'timeout' : 'error';
        } finally { b.done(); }
      }));
      st.last = next;
      D.stack.renderDots();
      const sig = D.stack.signature(next);
      if (sig !== st.sig) { st.sig = sig; for (const fn of st.subs.slice()) { try { fn(next); } catch { /* 구독자 오류가 폴링을 멈추지 않는다 */ } } }
    },
    /** 설계 §2.2 판정표. last 만 보는 순수 함수다(tests/test_mode3_stack_judge.js). */
    judge(last) {
      const lv = (level, key, vars = {}) => ({ level, key, vars });
      const anyChain = [last.aa, last.rp, last.wallet].find((h) => h?.chain);
      const chain = last.at === 0 ? lv('unknown', 'stack_unknown') : anyChain ? lv('ok', 'stack_head', { head: anyChain.chain.head }) : lv('bad', 'stack_chain_none');
      // 상한은 서비스가 체인에서 읽은 값이 정본이다. 서비스가 없으면 AA 의 하트비트 간격 2배를 임시 상한으로 쓴다.
      const maxAge = last.rp?.maxRootAge ?? (last.aa ? last.aa.heartbeatBlocks * 2 : null);
      const aa = !last.aa ? (last.errors.aa ? lv('bad', 'stack_no_response') : lv('unknown', 'stack_unknown'))
        : (maxAge && last.aa.rootAge !== null && last.aa.rootAge >= maxAge) ? lv('bad', 'stack_root_stale')
          : (maxAge && ((last.aa.rootAge !== null && last.aa.rootAge >= maxAge / 2) || last.aa.heartbeatBlocks >= maxAge)) ? lv('warn', 'stack_root_warn', { age: last.aa.rootAge ?? '?' })
            : last.aa.pendingSlots > 0 ? lv('warn', 'stack_pending_slots', { n: last.aa.pendingSlots }) : lv('ok', 'stack_ok');
      const rp = !last.rp ? (last.errors.rp ? lv('bad', 'stack_no_response') : lv('unknown', 'stack_unknown'))
        : !last.rp.active ? lv('bad', 'stack_rp_inactive') : last.rp.status !== 'approved' ? lv('warn', 'stack_rp_pending') : lv('ok', 'stack_ok');
      const wallet = !last.wallet ? (last.errors.wallet ? lv('bad', 'stack_no_response') : lv('unknown', 'stack_unknown'))
        : !last.wallet.ciaReachable ? lv('warn', 'stack_wallet_cia_down') : !last.wallet.registered ? lv('unknown', 'stack_wallet_unregistered') : lv('ok', 'stack_ok');
      return { aa, rp, wallet, chain };
    },
    /** 안내 바 오른쪽의 점 4개 + (열려 있으면) 패널. 언어·전문가 전환과 폴링마다 다시 그린다. */
    renderDots() {
      const st = D.stack.state; if (!st || !st.self) return;      // 폴링을 아직 걸지 않았으면(체험 모드만 구독한 상태) 점을 만들지 않는다
      const bar = document.getElementById('demoBar'); if (!bar) return;
      const tools = bar.querySelector('.bar-tools'); if (!tools) return;
      let dots = bar.querySelector('.stack-dots');
      if (!dots) { dots = document.createElement('div'); dots.className = 'stack-dots'; tools.insertBefore(dots, tools.firstChild); }
      const v = D.stack.judge(st.last);
      for (const role of ['aa', 'rp', 'wallet', 'chain']) {
        // 점은 한 번만 만들고 이후에는 색·문구만 갈아 끼운다 — 5초마다 다시 만들면 눌러 둔 초점이 폴링마다 날아간다.
        let b = dots.querySelector(`button.${role}`);
        if (!b) {
          b = document.createElement('button'); b.type = 'button'; b.className = `dot ${role}`;
          b.addEventListener('click', (ev) => { ev.stopPropagation(); st.open = !st.open; D.stack.renderDots(); });
          dots.appendChild(b);
        }
        const label = D.t(`stack_${role}`), msg = D.t(v[role].key, v[role].vars);
        b.className = `dot ${role} ${v[role].level}`;
        if (b.textContent !== label) b.textContent = label;       // 색만으로 구분하지 않는다(1차 §4.5) — 라벨과 판정 문구를 함께 붙인다
        b.title = `${label}: ${msg}`; b.setAttribute('aria-label', `${label}: ${msg}`); b.setAttribute('aria-expanded', st.open ? 'true' : 'false');
      }
      D.stack.renderPanel(v);
    },
    renderPanel(v) {
      const st = D.stack.state; const bar = document.getElementById('demoBar'); if (!st || !bar) return;
      let panel = document.getElementById('stackPanel');
      if (!panel) { panel = document.createElement('div'); panel.id = 'stackPanel'; panel.className = 'stack-panel'; bar.appendChild(panel); }
      panel.textContent = ''; panel.hidden = !st.open;
      if (!st.open) return;
      const title = document.createElement('strong'); title.className = 'panel-title'; title.textContent = D.t('stack_panel_title'); panel.appendChild(title);
      for (const role of ['aa', 'rp', 'wallet', 'chain']) {
        const j = v[role];
        const row = document.createElement('div'); row.className = `row ${role} ${j.level}`;
        const name = document.createElement('span'); name.className = 'name'; name.textContent = D.t(`stack_${role}`); row.appendChild(name);
        const body = document.createElement('div');
        const msg = document.createElement('p'); msg.className = 'msg'; msg.textContent = D.t(j.key, j.vars); body.appendChild(msg);
        const code = j.key === 'stack_rp_inactive' ? (st.last.rp?.inactiveReason ?? null) : (STACK_REASON[j.key] ?? null);
        const r = code ? D.reason(code) : null;
        if (r) {
          const c = document.createElement('p'); c.className = 'cause'; c.textContent = r.cause; body.appendChild(c);
          const a = document.createElement('p'); a.className = 'action'; a.textContent = r.action; body.appendChild(a);
          const el = document.createElement('code'); el.className = 'reason'; el.textContent = code; body.appendChild(el);
        }
        // 원본 응답은 전문가 보기에서만. 체인은 세 응답이 함께 준 값이라 따로 싣지 않는다.
        if (role !== 'chain') { const pre = document.createElement('pre'); pre.className = 'expert'; pre.textContent = st.last[role] ? JSON.stringify(st.last[role], null, 2) : (st.last.errors[role] ?? '—'); body.appendChild(pre); }
        row.appendChild(body); panel.appendChild(row);
      }
    },
  });
  /** 마지막 폴링 묶음 — 페이지·체험 모드가 읽는다(설계 §2.3). */
  Object.defineProperty(D.stack, 'last', { get() { return D.stack.state ? D.stack.state.last : null; } });
  window.Demo = D;
})();
