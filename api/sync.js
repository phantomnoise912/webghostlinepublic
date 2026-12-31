// Заказы, сообщения и клиенты. Клиент видит только своё, админ с кодом видит всё.
const crypto = require('crypto');
const hash = v => crypto.createHash('sha256').update(String(v || '')).digest();
const STATUSES = ['awaiting', 'paid', 'assembling', 'ready', 'done', 'cancelled'];
const s = (v, n) => String(v || '').trim().slice(0, n);
// Главный администратор. Только он назначает остальных
const OWNER_EMAIL = 'danisimov1205@mail.ru', OWNER_PHONE = '+79160111205';
const isOwner = u => u.email === OWNER_EMAIL && u.phone === OWNER_PHONE;
const PERMS = ['prod', 'ord', 'cli', 'sup', 'set'];
const fail = (status, message) => Object.assign(new Error(message), { status });

// Проверка пропуска, который выдаёт auth.js при входе
function userId(token, key) {
  const [body, sign] = String(token || '').split('.');
  if (!body || !sign) return null;
  const good = crypto.createHmac('sha256', key).update(body).digest('base64url');
  if (!crypto.timingSafeEqual(hash(sign), hash(good))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.e > Date.now() ? String(p.u) : null;
  } catch (e) { return null; }
}

// Удобное клиенту время встречи
function meeting(m) {
  if (!m || typeof m !== 'object') return null;
  const date = /^\d{4}-\d{2}-\d{2}$/.test(m.date) ? m.date : '';
  const time = v => /^([01]\d|2[0-3]):[0-5]\d$/.test(v) ? v : '';
  const any = m.any === true, from = any ? '' : time(m.from), to = any ? '' : time(m.to);
  if (from && to && from >= to) throw fail(400, 'Время «до» должно быть позже времени «от»');
  const note = s(m.note, 200);
  return any || date || from || to || note ? { any, date, from, to, note } : null;
}

const client = u => ({
  id: String(u.id), email: u.email, phone: u.phone,
  birth: u.birth_date ? u.birth_date.split('-').reverse().join('.') : '',
  city: u.city || '', tg: u.tg || '', created: Date.parse(u.created_at) || Date.now()
});

module.exports = async (req, res) => {
  const { SUPABASE_URL, SUPABASE_SECRET_KEY, ADMIN_CODE } = process.env;
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'Метод не поддерживается' });
  if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) return res.status(500).json({ error: 'Сервер не настроен' });

  const db = async (path, method = 'GET', body, prefer) => {
    const r = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
      method,
      headers: { apikey: SUPABASE_SECRET_KEY, 'Content-Type': 'application/json', Prefer: prefer || 'return=representation' },
      body: body ? JSON.stringify(body) : undefined
    });
    const text = await r.text();
    if (!r.ok) throw new Error(text);
    return text ? JSON.parse(text) : null;
  };
  // Следующий номер заказа = последний существующий + 1 (без заказов: 1001)
  const renumber = () => db('rpc/reset_order_seq', 'POST', {}).catch(e => console.error(e.message));
  const eq = v => 'eq.' + encodeURIComponent(String(v));

  try {
    const b = req.body || {};
    const admin = b.code !== undefined;
    // Пропуск нужен всегда: по нему видно, кто именно выполняет действие
    const uid = userId(b.token, SUPABASE_SECRET_KEY);
    const me0 = uid ? (await db(`users?id=${eq(uid)}&select=*`))[0] : null;
    if (!me0) throw fail(401, 'Войдите в аккаунт заново');
    let me = me0;

    const row = (await db('app_data?key=eq.admins&select=value'))[0];
    const admins = (row && row.value) || {};
    const owner = isOwner(me);
    const role = owner ? { owner: true, perms: PERMS } : admins[uid] ? { owner: false, perms: admins[uid] } : null;
    const can = p => admin && !!role && role.perms.includes(p);

    if (admin) {
      if (!ADMIN_CODE || ADMIN_CODE.length < 12) throw fail(500, 'Задайте ADMIN_CODE на Vercel (от 12 символов)');
      if (!crypto.timingSafeEqual(hash(b.code), hash(ADMIN_CODE))) {
        await new Promise(r => setTimeout(r, 1000));
        throw fail(403, 'Неверный код.');
      }
      if (!role) throw fail(403, 'Нет прав администратора');
      const need = { msg: 'sup', seen: 'sup', delChat: 'sup', status: 'ord', note: 'ord', delOrder: 'ord', delUser: 'cli', resetPw: 'cli' }[b.action];
      if (need && !can(need)) throw fail(403, 'Недостаточно прав');
      if ((b.action === 'clear' || b.action === 'setAdmin') && !owner) throw fail(403, 'Это может только главный администратор');
      if (b.action === 'delUser' || b.action === 'resetPw') {
        const target = (await db(`users?id=${eq(s(b.uid, 80))}&select=*`))[0];
        if (target && isOwner(target)) throw fail(403, 'Главного администратора так изменить нельзя');
        if (target && admins[target.id] && !owner) throw fail(403, 'Администраторов меняет только главный');
      }
    }
    const saveAdmins = () => db('app_data?on_conflict=key', 'POST', [{ key: 'admins', value: admins }], 'resolution=merge-duplicates');

    let created = null;
    const costRow = (await db('app_data?key=eq.costs&select=value'))[0];
    const costs = (costRow && costRow.value) || {};
    const say = (user_id, sender, text) => db('messages', 'POST', { user_id: String(user_id), sender, text });

    if (b.action === 'msg') {
      const text = s(b.text, 500);
      const to = admin ? s(b.uid, 80) : uid;
      if (text && to) await say(to, admin ? 'admin' : 'user', text);
    } else if (b.action === 'seen') {
      const owner = admin ? s(b.uid, 80) : uid;
      await db(`messages?user_id=${eq(owner)}&sender=eq.${admin ? 'user' : 'admin'}&seen=is.false`, 'PATCH', { seen: true });
    } else if (!admin && b.action === 'order') {
      const shop = Object.fromEntries((await db('app_data?select=key,value')).map(x => [x.key, x.value]));
      if (shop.settings && shop.settings.open === false) throw fail(400, 'Приём заказов временно приостановлен.');
      const open = await db(`orders?user_id=${eq(uid)}&status=eq.awaiting&select=id`);
      if (open.length >= 10) throw fail(429, 'Слишком много неоплаченных заказов');
      if (!Array.isArray(b.items) || !b.items.length || b.items.length > 50) throw fail(400, 'Корзина пуста');
      // Цены берутся из каталога на сервере, а не из браузера покупателя
      const items = b.items.map(i => {
        const qty = Math.min(99, Math.max(1, Math.floor(+i.qty) || 1));
        const p = shop.products ? shop.products.find(x => x.id === +i.id) : i;
        if (!p || p.inStock === false) throw fail(400, 'Часть товаров закончилась. Обновите страницу.');
        // Вкус, цвет или сопротивление: только из списка товара
        const label = { disp: 'вкус', liq: 'вкус', pod: 'цвет', coil: 'сопротивление' }[p.cat];
        const list = label && Array.isArray(p.opts) ? p.opts : [];
        const opt = list.length ? String(i.opt || '') : '';
        if (list.length && !list.includes(opt)) throw fail(400, `Выберите ${label}: ${p.name}`);
        const watts = p.cat === 'coil' && Array.isArray(p.watts) ? p.watts : [];
        const watt = watts.length ? String(i.watt || '') : '';
        if (watts.length && !watts.includes(watt)) throw fail(400, `Выберите мощность: ${p.name}`);
        const chosen = [opt && `${label}: ${s(opt, 60)}`, watt && `мощность: ${s(watt, 60)}`].filter(Boolean).join(', ');
        const name = s(p.name, 200) + (chosen ? ` (${chosen})` : '');
        const item = { id: +i.id, name, price: Math.max(0, +p.price || 0), qty };
        if (costs[+i.id] !== undefined) item.cost = +costs[+i.id];
        return item;
      });
      const total = items.reduce((a, i) => a + i.price * i.qty, 0);
      const meet = meeting(b.meet);
      const [o] = await db('orders', 'POST', { user_id: uid, items, total, place: s(b.place, 200), comment: s(b.comment, 400), ...(meet && { meet }) });
      created = o.id;
    } else if (!admin && b.action === 'cancel') {
      await db(`orders?id=${eq(+b.id)}&user_id=${eq(uid)}&status=eq.awaiting`, 'PATCH', { status: 'cancelled' });
    } else if (!admin && b.action === 'meet') {
      await db(`orders?id=${eq(+b.id)}&user_id=${eq(uid)}&status=not.in.(done,cancelled)`, 'PATCH', { meet: meeting(b.meet) });
    } else if (!admin && b.action === 'profile') {
      const birth = s(b.birth, 10).split('.').reverse().join('-');
      const date = new Date(birth);
      const limit = new Date();
      limit.setFullYear(limit.getFullYear() - 18);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(birth) || isNaN(date) || date > limit) throw fail(400, 'Доступ разрешён только с 18 лет.');
      [me] = await db(`users?id=${eq(uid)}`, 'PATCH', { birth_date: birth, city: s(b.city, 100), tg: s(b.tg, 40) });
    } else if (admin && b.action === 'status') {
      if (!STATUSES.includes(b.status)) throw fail(400, 'Неизвестный статус');
      const [o] = await db(`orders?id=${eq(+b.id)}`, 'PATCH', { status: b.status });
      if (o && b.status === 'ready') await say(o.user_id, 'admin', `Заказ №${o.id} готов к получению. Мы свяжемся с вами, чтобы договориться о встрече.`);
    } else if (admin && b.action === 'note') {
      await db(`orders?id=${eq(+b.id)}`, 'PATCH', { note: s(b.note, 500) });
    } else if (admin && b.action === 'delOrder') {
      await db(`orders?id=${eq(+b.id)}`, 'DELETE');
      await renumber();
    } else if (admin && b.action === 'setAdmin') {
      const id = s(b.uid, 80);
      const target = (await db(`users?id=${eq(id)}&select=*`))[0];
      if (!target || isOwner(target)) throw fail(400, 'Этому аккаунту нельзя изменить права');
      // Дата назначения лежит в списке прав и не меняется при их редактировании
      const since = admins[id] ? admins[id].find(x => x.startsWith('since:')) || 'since:0' : 'since:' + Date.now();
      if (Array.isArray(b.perms)) admins[id] = [...PERMS.filter(p => b.perms.includes(p)), since];
      else delete admins[id];
      await saveAdmins();
    } else if (admin && b.action === 'delChat') {
      const owner = s(b.uid, 80);
      if (owner) await db(`messages?user_id=${eq(owner)}`, 'DELETE');
    } else if (admin && b.action === 'delUser') {
      await db(`messages?user_id=${eq(s(b.uid, 80))}`, 'DELETE');
      await db(`users?id=${eq(s(b.uid, 80))}`, 'DELETE');
      if (admins[s(b.uid, 80)]) { delete admins[s(b.uid, 80)]; await saveAdmins(); }
    } else if (admin && b.action === 'resetPw') {
      const pw = String(b.password || '');
      if (pw.length < 8 || pw.length > 72) throw fail(400, 'Пароль: от 8 символов');
      const ok = await db('rpc/admin_reset_password', 'POST', { p_id: s(b.uid, 80), p_new: pw });
      if (!ok) throw fail(404, 'Клиент не найден');
    } else if (admin && b.action === 'clear') {
      await db('orders?id=gt.0', 'DELETE');
      await renumber();
      await db('messages?id=gt.0', 'DELETE');
    } else if (b.action !== 'get') throw fail(400, 'Неизвестное действие');

    // Без нужного права администратор получает только своё, как обычный клиент
    const mine = `&user_id=${eq(uid)}`;
    const seeOrders = can('ord') || can('cli'), seeUsers = seeOrders || can('sup');
    const [orders, msgs, users] = await Promise.all([
      db(`orders?select=*&order=id.desc&limit=1000${seeOrders ? '' : mine}`),
      db(`messages?select=*&order=id.desc&limit=1000${can('sup') ? '' : mine}`),
      seeUsers ? db('users?select=*&limit=1000') : [me]
    ]);
    return res.status(200).json({
      created,
      costs: can('prod') || can('ord') ? costs : undefined,
      role,
      admins: admin && owner ? admins : undefined,
      users: users.map(u => ({ ...client(u), admin: admin && (isOwner(u) ? 'owner' : admins[u.id] ? 'admin' : ''), since: admin && admins[u.id] ? +((admins[u.id].find(x => x.startsWith('since:')) || '').slice(6)) : 0 })),
      orders: orders.map(o => ({
        id: o.id, uid: o.user_id, meet: o.meet || null,
        // Себестоимость видят только админы с доступом к заказам
        items: o.items.map(({ cost, ...i }) => can('ord') ? { ...i, cost: cost ?? costs[i.id] } : i), total: +o.total, place: o.place, comment: o.comment,
        status: o.status, created: Date.parse(o.created_at), note: can('ord') ? o.note : ''
      })),
      msgs: msgs.reverse().map(m => ({ id: m.id, uid: m.user_id, from: m.sender, text: m.text, seen: m.seen, ts: Date.parse(m.created_at) }))
    });
  } catch (e) {
    if (e.status) return res.status(e.status).json({ error: e.message });
    console.error(e.message);
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
};
