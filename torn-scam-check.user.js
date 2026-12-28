// ==UserScript==
// @name         Torn - Am I Going To Be Scammed?
// @namespace    torn-scam-check
// @version      1.8.0
// @author       Grif
// @updateURL    https://raw.githubusercontent.com/grifsstuff/TornScamChecker/main/torn-scam-check.user.js
// @downloadURL  https://raw.githubusercontent.com/grifsstuff/TornScamChecker/main/torn-scam-check.user.js
// @description  Scam risk check on profiles, private chats and received mail, using the official Torn API (profile + forum search)
// @match        https://www.torn.com/*
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_registerMenuCommand
// @connect      api.torn.com
// @run-at       document-idle
// ==/UserScript==

(function () {
  'use strict';

  const API = 'https://api.torn.com/v2';
  const MAX_PAGES = 5;      // 20 posts per page, per search
  const WINDOW = 200;       // characters either side of a name/ID that keywords must fall in

  // [label, regex, points]. Edit these to tune the script.
  const KEYWORDS = [
    ['scam',           /\bscam(s|med|mer|mers|ming)?\b/i, 10],
    ['ripped off',     /\brip(ped)?[ -]?(me |us )?off\b|\bripper\b/i, 8],
    ['theft',          /\b(stole|stolen|steals?|stealing|thief|thieves|theif|theft|robbed|emptied)\b/i, 7],
    ['never paid',     /\b(never|didn'?t|did not|hasn'?t|won'?t|refus\w+ to) (pay|paid|return|returned|send|sent|repay|repaid)\b/i, 8],
    ['ran off',        /\b(ran|run|made) off with\b|\bdisappeared with\b|\bkept (my|the) (money|cash|items?|property|company)\b/i, 8],
    ['fake / bait',    /\b(fake|bait[ -]?and[ -]?switch|switched the|swapped the|price switch)\b/i, 5],
    ['buymug',         /\b(buy|bazaar)[ -]?mug(s|ged|ger|ging)?\b/i, 6],
    ['trademug',       /\btrade[ -]?mug(s|ged|ger|ging)?\b/i, 7],
    ['loan / invest',  /\b(loan shark|ponzi|double your|investment scam|defaulted)\b/i, 5],
    ['warning',        /\b(beware|avoid (him|her|them|this (player|guy|person))|do ?n[o']t trust|not to be trusted|untrustworthy|blacklist(ed)?)\b/i, 4],
  ];

  // Defences and vouches. These are removed from the text BEFORE keyword matching.
  const VOUCH = /\b(not (a )?scam(mer)?|never scam(med|s)?|didn'?t scam|no scam(mer)?s?|anti[ -]?scam|legit|trustworthy|trusted|vouch(ed|ing)?|smooth (trade|transaction)|paid (me )?(back|out|in full|instantly))\b/gi;

  // ---------- analysis (pure functions) ----------

  const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  function plain(html) {
    return new DOMParser().parseFromString(String(html || '').replace(/<(br|\/p|\/div|\/li|\/td)[^>]*>/gi, ' $&'), 'text/html').body.textContent.replace(/\s+/g, ' ');
  }

  // Who did what? Keywords only score when the post ties the accusation to this player.
  function role(text, title, name) {
    const N = `(?<![A-Za-z0-9_-])(?:${name})(?: ?\\[\\d+\\])?(?![A-Za-z0-9_-])`;
    const test = (p) => new RegExp(p, 'i').test(text);
    const DID = '(?:scammed|steals|stole|robbed|emptied|trade ?mugged|buy ?mugged|ripped (?:me|us|him|her|them) off|never paid|did ?n[o\']t pay|ran off|took (?:my|our|the) )';
    const accused =
      test(`${N},? (?:has |had |just |also )?${DID}`) ||
      test(`(?:scammed|robbed|mugged|ripped off|stolen from \\w+) by ${N}`) ||
      test(`${N} (?:is |= ?)?(?:an? )?(?:scammer|thief|theif)\\b`) ||
      test(`\\b(?:scammer|thief|theif|beware(?: of)?|avoid|do ?n[o']t trust) ?:? ${N}`) ||
      test(`${N}[^.!?]{0,40}not to be trusted`) ||
      test(`${N}[^.!?]{0,60}\\b(?:after (?:he|she|they) (?:emptied|stole|robbed|scammed)|(?:his|her|their) (?:vault )?theft)`);
    const victim =
      test(`\\b(?:scammed|robbed|mugged|stole from|stealing from) ${N}`) ||
      test(`${N} (?:got|was|were|has been|have been) (?:scammed|robbed|mugged|ripped off)`) ||
      test(`${N}'s (?:faction )?(?:vault|armou?ry)`);
    if (accused) return 'accused';
    if (victim) return 'victim';
    const inTitle = new RegExp(N, 'i').test(title);
    return inTitle && KEYWORDS.some(([, re]) => re.test(title.replace(VOUCH, ' '))) ? 'accused' : 'unclear';
  }

  // Quoted faction log lines showing a player paying or giving themselves faction property
  function factionLog(text, name) {
    let money = 0;
    const pay = new RegExp(`(?<![A-Za-z0-9_-])(?:${name}) was paid \\$([\\d,]+)[^.]{0,80}?from the faction by (?:${name})(?![A-Za-z0-9_-])`, 'gi');
    for (let m; (m = pay.exec(text));) money += Number(m[1].replace(/,/g, ''));
    const items = new RegExp(`(?<![A-Za-z0-9_-])(?:${name}) gave [\\d,]+x [^.]{1,40}? to themselves from the faction armou?ry`, 'i').test(text);
    return { found: money > 0 || items, money };
  }

  // Largest money figure such as 14b, 500m or $2,000,000
  function biggestAmount(text) {
    let best = 0;
    const re = /\$ ?(\d[\d,]*(?:\.\d+)?) ?([kmb])?(?![\w,])|\b(\d+(?:\.\d+)?) ?([mb]|bil|billion|mil|million)\b/gi;
    for (let m; (m = re.exec(text));) {
      const unit = (m[2] || m[4] || '')[0];
      const n = Number((m[1] || m[3]).replace(/,/g, '')) * ({ k: 1e3, m: 1e6, b: 1e9 }[unit && unit.toLowerCase()] || 1);
      best = Math.max(best, n);
    }
    return best;
  }

  const money = (n) => n >= 1e9 ? `$${+(n / 1e9).toFixed(2)}b` : n >= 1e6 ? `$${+(n / 1e6).toFixed(1)}m` : `$${n.toLocaleString('en-GB')}`;

  const ADMITS = /\bI(?:['’]m| am|['’]ve| have| just)? (?:stealing|stole|stolen|robbed|emptied|scammed) (?:(?:that|the|your|their|our|my|a) )?(?:[\w'’-]+ ){0,2}?(?:shell|vault|armou?ry|money|funds|faction|company)\b/i;

  function admission(post, title, body) {
    const said = ADMITS.exec(body);
    if (!said) return null;
    return {
      id: post.id, threadId: post.thread_id, forumId: post.forum_id, title,
      author: post.author.username, authorId: post.author.id, time: post.created_time,
      tags: ['own statement'], points: 40, vouches: 0, namedInTitle: false, kind: 'accused',
      amount: 0, admitted: true, titleOnly: false, vault: false,
      snippet: body.slice(Math.max(0, said.index - 80), said.index + 160),
    };
  }

  // Player-made lists: "Name [ID] | level | offence | Attack | battle stats | Proof".
  // Matched on ID, so common names like "Hat" are safe. The battle stats figure is NOT money, so it's ignored.
  function listEntry(post, title, body, target) {
    const row = new RegExp(`(?:\\[${target.id}\\]|(?<![\\w=\\[])${target.id})\\]?\\s+\\d{1,3}\\s+((?:(?!\\bAttack\\b\\s+[\\d.]+[kmb])[^\\[\\]]){3,80}?)\\s+Attack\\b\\s+[\\d.]+[kmb]`, 'i').exec(body);
    if (!row) return null;
    const offence = row[1].trim();
    const bad = !/\bchain\b/i.test(offence);
    let points = 0;
    let tags = [];
    if (bad && /thief|theft|stole/i.test(offence)) { points = 25; tags = ['theft']; }
    else if (bad && /scam/i.test(offence)) { points = 25; tags = ['scam']; }
    else if (/(buy|trade|bazaar) ?mug/i.test(offence)) { points = 10; tags = [/trade ?mug/i.test(offence) ? 'trademug' : 'buymug']; }
    if ((Date.now() / 1000 - post.created_time) / 86400 >= 730) points *= 0.5;
    return {
      id: post.id, threadId: post.thread_id, forumId: post.forum_id, title,
      author: post.author ? post.author.username : '?', authorId: post.author ? post.author.id : 0,
      time: post.created_time, tags, points, vouches: 0, namedInTitle: false, kind: points ? 'accused' : 'unclear',
      amount: 0, listed: offence, titleOnly: false, vault: /vault/i.test(offence),
      snippet: `${target.name} [${target.id}] is listed as: ${offence}`,
    };
  }

  function analysePost(post, target) {
    const own = !!post.author && post.author.id === target.id;
    const title = String(post.thread_title || '');
    const body = plain(post.content);
    // Their own posts only count if they say they are taking something
    if (own) return admission(post, title, body);
    const entry = listEntry(post, title, body, target);
    if (entry) return entry;
    // Whole-token match, so "Bob" doesn't match "Bobby" and ID 123 doesn't match 41234
    const who = new RegExp(`(?<![A-Za-z0-9_-])(${esc(target.name)}|${target.id})(?![A-Za-z0-9_-])`, 'gi');

    const windows = [];
    let m;
    while ((m = who.exec(body)) && windows.length < 5) {
      windows.push(body.slice(Math.max(0, m.index - WINDOW), m.index + m[0].length + WINDOW));
    }
    const saidInBody = windows.length > 0;
    who.lastIndex = 0;
    const namedInTitle = who.test(title);
    if (namedInTitle) windows.push(title + ' ' + body.slice(0, WINDOW * 2));
    if (!windows.length) return null;

    const near = windows.join(' | ');
    const vouches = (near.match(VOUCH) || []).length;
    // A thread titled e.g. "Scammer alert" makes a name mention inside it relevant
    const haystack = (near + ' | ' + title).replace(VOUCH, ' ');
    const hits = KEYWORDS.filter(([, re]) => re.test(haystack));

    const name = `${esc(target.name)}|${target.id}`;
    const log = factionLog(body, name);
    const clean = (body + ' ' + title).replace(VOUCH, ' ');
    const kind = log.found ? 'accused' : role(clean, title, name);

    let points = 0;
    let amount = 0;
    const ageDays = (Date.now() / 1000 - post.created_time) / 86400;
    if (log.found) {
      points = ageDays < 730 ? 40 : 25;
      amount = log.money;
      hits.unshift(['faction log']);
    } else if (hits.length && kind === 'accused') {
      const best = Math.max(...hits.map((h) => h[2]));
      points = best + Math.min(4, hits.length - 1);
      if (namedInTitle) points *= 1.8;
      points *= ageDays < 180 ? 1 : ageDays < 730 ? 0.6 : 0.3;
      if (post.author && post.author.karma < 10) points *= 0.6;
      if (vouches) points *= 0.5;
      // Only amounts in the same sentence as their name, so other people's thefts aren't counted
      const named = new RegExp(`(?<![A-Za-z0-9_-])(?:${name})(?![A-Za-z0-9_-])`, 'i');
      amount = Math.max(0, ...body.split(/(?<=[.!?])\s+/).filter((x) => named.test(x)).map(biggestAmount));
      const size = amount >= 1e10 ? 20 : amount >= 1e9 ? 12 : amount >= 1e8 ? 6 : 0;
      points += size * (vouches ? 0.5 : 1);
    }
    const at = Math.max(0, near.search(who));
    return {
      id: post.id, threadId: post.thread_id, forumId: post.forum_id, title,
      author: post.author ? post.author.username : '?',
      authorId: post.author ? post.author.id : 0,
      time: post.created_time, tags: hits.map((h) => h[0]), points, vouches, namedInTitle,
      kind, amount, proof: log.found, titleOnly: !saidInBody, vault: log.found || /\b(vault|armou?ry)\b/i.test(title + ' ' + near),
      snippet: near.slice(Math.max(0, at - 80), at + 160),
    };
  }

  function profileFactors(p) {
    const out = [];
    const ratio = p.friends / Math.max(1, p.enemies);
    const total = p.friends + p.enemies;
    if (total >= 10 && ratio < 0.25) out.push([12, `Far more enemies than friends (${p.friends} / ${p.enemies})`]);
    else if (total >= 10 && ratio < 1) out.push([6, `More enemies than friends (${p.friends} / ${p.enemies})`]);
    else out.push([0, `Friends / enemies: ${p.friends} / ${p.enemies}`]);

    if (p.age < 30) out.push([12, `Very new account (${p.age} days)`]);
    else if (p.age < 180) out.push([6, `Young account (${p.age} days)`]);
    else if (p.age > 1825) out.push([-5, `Old account (${p.age} days)`]);

    if (p.karma < 0) out.push([8, `Negative forum karma (${p.karma})`]);
    else if (p.karma > 500) out.push([-4, `High forum karma (${p.karma})`]);

    const state = p.status && p.status.state;
    if (state === 'Federal' || state === 'Fallen') out.push([20, `Account status: ${state}`]);
    return out;
  }

  // Staff roles that aren't allowed to scam. Civilian, Reporter and every other role are scored normally.
  const EXEMPT_ROLES = ['Admin', 'Officer', 'Moderator', 'Helper', 'Committee'];

  // Replies that don't name them only share the thread title's accusation, so they aren't extra accusers
  function accusations(matches) {
    const hits = matches.filter((m) => m.points > 0);
    const named = new Set(hits.filter((m) => !m.titleOnly).map((m) => m.threadId));
    return hits.filter((m) => !m.titleOnly || !named.has(m.threadId))
      .map((m) => (m.titleOnly ? { ...m, authorId: `thread ${m.threadId}` } : m));
  }

  function score(profile, matches) {
    const factors = profileFactors(profile);
    const base = factors.reduce((a, f) => a + f[0], 0);

    // Each accuser counts once (their strongest post), so one angry person can't max the score
    const byAuthor = new Map();
    for (const m of accusations(matches)) {
      if (m.points > 0) byAuthor.set(m.authorId, Math.max(m.points, byAuthor.get(m.authorId) || 0));
    }
    const accusers = byAuthor.size;
    let forum = [...byAuthor.values()].sort((a, b) => b - a).reduce((a, v, i) => a + v / (1 + i * 0.25), 0) * 1.5;
    const vouches = matches.filter((m) => m.vouches && !m.points).length;
    forum = Math.max(0, forum - Math.min(10, vouches * 2));
    if (accusers === 1 && !matches.some((m) => m.proof || m.admitted)) forum = Math.min(forum, 30);

    const proof = matches.some((m) => m.proof || m.admitted);
    let total = Math.round(Math.min(100, Math.max(0, base + Math.min(80, forum))));
    if (proof) total = Math.max(60, total);
    const label = total >= 60 ? 'HIGH RISK' : total >= 30 ? 'BE CAREFUL' : total >= 15 ? 'Some flags' : 'Few red flags found';
    const colour = total >= 60 ? '#c0392b' : total >= 30 ? '#d68910' : total >= 15 ? '#b7950b' : '#1e8449';
    if (EXEMPT_ROLES.includes(profile.role)) {
      return {
        total: 0, label: `Torn ${profile.role}`, colour: '#1e8449', accusers, vouches,
        factors: [[0, `Staff role: ${profile.role}. Staff are not allowed to scam, so the score is 0.`]],
      };
    }
    return { total, label, colour, factors, accusers, vouches };
  }

  // ---------- works in both TornPDA and Tampermonkey ----------

  // TornPDA swaps the text below for your API key. Elsewhere it stays as a # placeholder.
  const PDA_KEY = '###PDA-APIKEY###';
  const HAS_PDA_KEY = !PDA_KEY.startsWith('#');

  function load(name, fallback) {
    if (typeof GM_getValue === 'function') return GM_getValue(name, fallback);
    const v = localStorage.getItem('scamCheck_' + name);
    return v === null ? fallback : JSON.parse(v);
  }

  function save(name, value) {
    if (typeof GM_setValue === 'function') GM_setValue(name, value);
    else localStorage.setItem('scamCheck_' + name, JSON.stringify(value));
  }

  function summarise(matches) {
    const hits = accusations(matches);
    if (!hits.length) return [matches.length ? 'Mentioned, but no post clearly accuses them.' : ''].filter(Boolean);
    const players = new Set(hits.map((m) => m.authorId)).size;
    const types = [];
    if (hits.some((m) => m.vault && m.tags.some((t) => t === 'theft' || t === 'faction log'))) types.push('vault or armoury theft');
    else if (hits.some((m) => m.tags.includes('theft'))) types.push('theft');
    for (const [tag, words] of [['trademug', 'trade mugging'], ['buymug', 'buy mugging'], ['loan / invest', 'loan or investment scams'], ['never paid', 'not paying'], ['scam', 'scamming']]) {
      if (hits.some((m) => m.tags.includes(tag))) types.push(words);
    }
    if (hits.every((m) => m.admitted)) return ['Their own post says they are taking faction or company property.', `Most recent: ${new Date(Math.max(...hits.map((m) => m.time)) * 1000).toLocaleDateString('en-GB')}.`];
    const lines = [`${players} player${players > 1 ? 's allege' : ' alleges'} ${types.slice(0, 3).join(', ') || 'wrongdoing'}.`];
    const amount = Math.max(...hits.map((m) => m.amount));
    if (amount) lines.push(`Largest amount linked to them: ${money(amount)}.`);
    if (hits.some((m) => m.proof)) lines.push('A post quotes faction log lines showing them taking faction property (check it, text can be faked).');
    if (hits.some((m) => m.admitted)) lines.push('Their own post says they are taking faction or company property.');
    const listed = [...new Set(hits.filter((m) => m.listed).map((m) => m.listed))];
    if (listed.length) lines.push(`On a player-made list as: ${listed.join(', ')}.`);
    lines.push(`Most recent: ${new Date(Math.max(...hits.map((m) => m.time)) * 1000).toLocaleDateString('en-GB')}.`);
    return lines;
  }

  // ---------- API ----------

  let calls = [];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  function getKey() {
    if (HAS_PDA_KEY) return PDA_KEY;
    let key = load('apiKey', '');
    if (!key) {
      key = (prompt('Enter a Torn PUBLIC API key.\nStored on this device and only sent to api.torn.com.') || '').trim();
      if (key) save('apiKey', key);
    }
    if (!key) throw new Error('No API key entered.');
    return key;
  }

  async function request(url) {
    const headers = { Authorization: 'ApiKey ' + getKey() };
    const parse = (text) => {
      try { return JSON.parse(text); } catch (e) { throw new Error('Bad response from Torn API'); }
    };
    if (typeof PDA_httpGet === 'function') {
      let timer;
      const timeout = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Torn API timed out')), 20000); });
      try {
        const r = await Promise.race([PDA_httpGet(url, headers), timeout]);
        return parse(r.responseText);
      } finally {
        clearTimeout(timer);
      }
    }
    const text = await new Promise((resolve, reject) => {
      GM_xmlhttpRequest({
        method: 'GET', url, headers, timeout: 20000,
        onload: (r) => resolve(r.responseText),
        onerror: () => reject(new Error('Network error')),
        ontimeout: () => reject(new Error('Torn API timed out')),
      });
    });
    return parse(text);
  }

  async function api(url, say, retried) {
    if (url.includes('/forum/search')) { // Torn allows 20 searches a minute; stay at 18
      calls = calls.filter((t) => Date.now() - t < 60000);
      if (calls.length >= 18) {
        say('Waiting for the search rate limit...');
        await sleep(60000 - (Date.now() - calls[0]));
      }
      calls.push(Date.now());
    }
    const data = await request(url);
    if (data.error) {
      if (data.error.code === 5 && !retried) {
        say('Rate limited, retrying in 60s...');
        await sleep(60000);
        return api(url, say, true);
      }
      if (data.error.code === 2) save('apiKey', '');
      throw new Error(`API error ${data.error.code}: ${data.error.error}`);
    }
    return data;
  }

  async function search(term, filter, say) {
    let url = `${API}/forum/search?name=${encodeURIComponent('"' + term + '"')}&filters=${filter}`;
    const posts = [];
    let pages = 0;
    while (url && pages < MAX_PAGES) {
      say(`Searching ${filter.replace('_', ' ')} for ${term} (page ${pages + 1})...`);
      const data = await api(url, say);
      posts.push(...(data.search || []));
      pages++;
      const next = data._metadata && data._metadata.links && data._metadata.links.next;
      url = data.search && data.search.length && next && next.startsWith('https://api.torn.com/') ? next : null;
    }
    return { posts, truncated: !!url };
  }

  // ---------- 6 hour cache ----------

  const CACHE_MS = 6 * 60 * 60 * 1000;
  const CACHE_PLAYERS = 30; // oldest are dropped beyond this, to keep storage small

  function readCache() {
    const all = load('cache4', {});
    for (const k of Object.keys(all)) if (Date.now() - all[k].at >= CACHE_MS) delete all[k];
    return all;
  }

  function writeCache(id, entry) {
    const all = readCache();
    all[id] = entry;
    Object.keys(all).sort((a, b) => all[b].at - all[a].at).slice(CACHE_PLAYERS).forEach((k) => delete all[k]);
    try { save('cache4', all); } catch (e) { /* storage full: carry on without caching */ }
  }

  // ---------- UI ----------

  function el(tag, style, text) {
    const n = document.createElement(tag);
    if (style) n.style.cssText = style;
    if (text !== undefined) n.textContent = text; // textContent only: forum text is untrusted
    return n;
  }

  const BTN = 'padding:7px 14px;margin:6px 6px 0 0;border:0;border-radius:4px;background:#444;color:#fff;font-weight:bold;cursor:pointer;';

  function build(id) {
    const box = el('div', 'margin:10px 0;padding:10px;border-radius:6px;background:#222;color:#ddd;font:13px/1.5 Arial;');
    box.className = 'scam-check';
    const start = el('button', BTN, 'Am I going to be scammed?');
    const result = el('div');
    const status = el('div', 'margin-top:4px;opacity:.75;');
    const actions = el('div');
    box.append(start, result, status, actions);

    const say = (t) => { status.textContent = t; };
    const state = { at: 0, profile: null, matches: new Map(), done: [], truncated: false };

    // The three searches, keyed by the name shown under "Checked:"
    const STAGES = {
      'opening posts by name': () => [[state.profile.name], ['titles', 'original_posts']],
      'replies by name': () => [[state.profile.name], ['replies']],
      'posts by ID': () => [[String(id)], ['titles', 'all']],
    };
    const FIRST = 'opening posts by name';

    function remember() {
      writeCache(id, {
        at: state.at, profile: state.profile, matches: [...state.matches.values()],
        done: state.done, truncated: state.truncated,
      });
    }

    async function run(terms, filters, stageName) {
      for (const filter of filters) {
        for (const term of terms) {
          const r = await search(term, filter, say);
          state.truncated = state.truncated || r.truncated;
          for (const post of r.posts) {
            const a = analysePost(post, state.profile);
            if (a) state.matches.set(a.id, a);
          }
        }
      }
      // Lists name people by ID, and common names can bury them in a name search
      if (stageName === FIRST) {
        const r = await search(String(id), 'original_posts', say);
        state.truncated = state.truncated || r.truncated;
        for (const post of r.posts) {
          const a = analysePost(post, state.profile);
          if (a) state.matches.set(a.id, a);
        }
      }
      if (!state.done.includes(stageName)) state.done.push(stageName);
    }

    function render(lastFound) {
      const list = [...state.matches.values()].sort((a, b) => b.points - a.points || b.time - a.time);
      const s = score(state.profile, list);
      result.textContent = '';
      result.append(el('div', `margin-top:8px;padding:8px;border-radius:4px;background:${s.colour};color:#fff;font-weight:bold;font-size:15px;`,
        `${s.label}: ${s.total}/100`));
      if (lastFound === 0) result.append(el('div', 'margin-top:6px;font-weight:bold;', 'No scam threads found in that search.'));
      for (const line of summarise(list)) result.append(el('div', 'margin-top:4px;font-weight:bold;', line));
      for (const [pts, why] of s.factors) result.append(el('div', '', `${why}${pts ? ` (${pts > 0 ? '+' : ''}${pts})` : ''}`));
      result.append(el('div', '', `Different players making possible accusations: ${s.accusers}. Vouches/defences: ${s.vouches}.`));
      result.append(el('div', 'opacity:.75;', `Checked: ${state.done.join(', ')}.${state.truncated ? ' Older results were not fetched.' : ''}`));
      const mins = Math.floor((Date.now() - state.at) / 60000);
      const age = mins < 1 ? 'just now' : mins < 60 ? `${mins} min ago` : `${Math.floor(mins / 60)} h ${mins % 60} min ago`;
      result.append(el('div', 'opacity:.75;', `Data fetched ${age}. Kept for 6 hours.`));
      result.append(el('div', 'opacity:.75;', 'This is keyword matching, not proof. Read the posts, and always use the trade window.'));

      const details = el('details', 'margin-top:8px;');
      details.append(el('summary', 'cursor:pointer;font-weight:bold;', `Threads and replies naming them (${list.length})`));
      const scroller = el('div', 'max-height:350px;overflow:auto;');
      for (const m of list) {
        const item = el('div', 'padding:6px 0;border-top:1px solid #444;');
        const link = el('a', 'color:#6cb4ff;font-weight:bold;', m.title || 'Thread');
        link.href = `https://www.torn.com/forums.php#/p=threads&f=${Number(m.forumId)}&t=${Number(m.threadId)}&b=0&a=0&to=${Number(m.id)}`;
        link.target = '_blank';
        link.rel = 'noopener';
        item.append(link,
          el('div', 'opacity:.75;', `${m.author} · ${new Date(m.time * 1000).toLocaleDateString('en-GB')} · ${m.points ? m.tags.join(', ') : m.kind === 'victim' ? 'possibly the victim' : 'mention only'}`),
          el('div', '', '...' + m.snippet + '...'));
        scroller.append(item);
      }
      details.append(scroller);
      result.append(details);
    }

    // Runs one job at a time, so two buttons can't overwrite each other's results
    async function busy(work) {
      if (box.dataset.busy) return;
      box.dataset.busy = '1';
      try {
        await work();
        say('');
      } catch (e) {
        say(e.message);
      } finally {
        delete box.dataset.busy;
      }
    }

    function button(label, work) {
      const b = el('button', BTN, label);
      b.addEventListener('click', () => busy(work));
      return b;
    }

    const flagged = () => [...state.matches.values()].filter((m) => m.points > 0).length;

    async function stage(name) {
      const before = flagged();
      const [terms, filters] = STAGES[name]();
      await run(terms, filters, name);
      remember();
      render(flagged() - before);
      showButtons();
    }

    function showButtons() {
      actions.textContent = '';
      if (!state.done.includes('replies by name')) actions.append(button('Check all replies', () => stage('replies by name')));
      if (!state.done.includes('posts by ID')) actions.append(button(`Search by ID [${id}]`, () => stage('posts by ID')));
      actions.append(button('Refresh', refresh));
    }

    async function loadProfile() {
      say('Loading profile...');
      state.profile = (await api(`${API}/user/${id}/profile`, say)).profile;
      state.at = Date.now();
    }

    // Fetch everything already checked again. The old result stays if this fails.
    async function refresh() {
      const old = { ...state };
      try {
        await loadProfile();
        state.matches = new Map();
        state.done = [];
        state.truncated = false;
        for (const name of old.done) {
          const [terms, filters] = STAGES[name]();
          await run(terms, filters, name);
        }
      } catch (e) {
        Object.assign(state, old);
        throw e;
      }
      remember();
      render();
      showButtons();
    }

    start.addEventListener('click', () => busy(async () => {
      start.disabled = true;
      try {
        await loadProfile();
        await stage(FIRST);
        start.remove();
        if (!load('myId', 0)) {
          const me = await api(`${API}/user/basic`, say).catch(() => null);
          if (me && me.profile) save('myId', me.profile.id);
        }
      } finally {
        start.disabled = false;
      }
    }));

    const cached = readCache()[id];
    if (cached) {
      Object.assign(state, cached, { matches: new Map(cached.matches.map((m) => [m.id, m])) });
      start.remove();
      render();
      showButtons();
    }

    return box;
  }

  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('Reset API key', () => { save('apiKey', ''); save('myId', 0); });
  }
  // ---------- where the buttons go ----------

  const panels = new Map(); // so closing a panel mid-search doesn't start a second search

  function openPanel(id) {
    let wrap = document.getElementById('scam-panel');
    if (!wrap) {
      wrap = el('div', 'position:fixed;top:60px;right:8px;width:360px;max-width:calc(100vw - 16px);max-height:80vh;overflow:auto;z-index:2147483647;box-shadow:0 4px 20px #000;background:#222;border-radius:6px;');
      wrap.id = 'scam-panel';
      document.body.append(wrap);
    }
    const close = el('button', BTN, 'Close');
    close.addEventListener('click', () => wrap.remove());
    let box = panels.get(id);
    if (!box || !box.dataset.busy) { // rebuild from the cache, which also drops expired results
      box = build(id);
      panels.set(id, box);
    }
    wrap.textContent = '';
    wrap.append(close, box);
    const start = box.querySelector('button');
    if (start.textContent.startsWith('Am I')) start.click(); // nothing cached: check straight away
  }

  const xid = (a) => Number((/XID=(\d+)/.exec(a.getAttribute('href') || '') || [])[1]) || 0;

  // anchor = the element the button goes after (defaults to the player's link)
  function addTag(link, anchor = link) {
    const id = xid(link);
    if (!id || id === load('myId', 0)) return;
    const next = anchor.nextElementSibling;
    if (next && next.dataset.scamTag === String(id)) return;
    if (next && next.dataset.scamTag) next.remove();
    // A span, not a button: the DM header is itself a <button>
    const b = el('span', 'flex:none;margin:0 4px;padding:1px 5px;border-radius:3px;background:#c0392b;color:#fff;font:bold 10px/14px Arial;cursor:pointer;', 'Scam?');
    b.dataset.scamTag = String(id);
    b.title = 'Am I going to be scammed?';
    b.setAttribute('role', 'button');
    // Stop the header from dragging or minimising the chat when the tag is pressed
    for (const type of ['pointerdown', 'mousedown', 'touchstart']) b.addEventListener(type, (e) => e.stopPropagation());
    b.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      openPanel(id);
    });
    anchor.after(b);
  }

  function scan() {
    // Private chats: the header's avatar links to the other player
    document.querySelectorAll('#chatRoot [class*="header___"] a[data-label="avatar"][href*="XID="]').forEach((a) => {
      const name = a.parentElement.querySelector('[class*="title___"]');
      addTag(a, name || a);
    });

    // Opened mail: next to the sender's name
    if (location.pathname === '/messages.php') {
      document.querySelectorAll('div.reply-mail-container p.bold.m-bottom10 a[href*="XID="]').forEach((a) => addTag(a));
    }

    // Profile page: the full box at the top
    if (location.pathname === '/profiles.php') {
      const id = Number(new URL(location.href).searchParams.get('XID'));
      const host = document.querySelector('.content-wrapper');
      if (id && host && !document.getElementById('scam-profile')) {
        const holder = el('div');
        holder.id = 'scam-profile';
        holder.append(build(id));
        host.prepend(holder);
      }
    }
  }

  // Torn loads chat and mail after the page, so keep looking
  scan();
  setInterval(scan, 1000);
})();
