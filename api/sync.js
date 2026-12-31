// Заказы, сообщения и клиенты. Клиент видит только своё, админ с кодом видит всё.
const crypto = require('crypto');
const hash = v => crypto.createHash('sha256').update(String(v || '')).digest();
const STATUSES = ['awaiting', 'paid', 'assembling', 'ready', 'done', 'cancelled'];
const s = (v, n) => String(v || '').trim().slice(0, n);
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

  const db = async (path, method = 'GET', body) => {
    const r = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
      method,
      headers: { apikey: SUPABASE_SECRET_KEY, 'Content-Type': 'application/json', Prefer: 'return=representation' },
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
    let uid = null, me = null;

    if (admin) {
      if (!ADMIN_CODE || ADMIN_CODE.length < 12) throw fail(500, 'Задайте ADMIN_CODE на Vercel (от 12 символов)');
      if (!crypto.timingSafeEqual(hash(b.code), hash(ADMIN_CODE))) {
        await new Promise(r => setTimeout(r, 1000));
        throw fail(403, 'Неверный код.');
      }
    } else {
      uid = userId(b.token, SUPABASE_SECRET_KEY);
      if (uid) me = (await db(`users?id=${eq(uid)}&select=*`))[0];
      if (!me) throw fail(401, 'Войдите в аккаунт заново');
    }

    let created = null;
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
        return { id: +i.id, name: s(p.name, 200), price: Math.max(0, +p.price || 0), qty };
      });
      const total = items.reduce((a, i) => a + i.price * i.qty, 0);
      const [o] = await db('orders', 'POST', { user_id: uid, items, total, place: s(b.place, 200), comment: s(b.comment, 400) });
      created = o.id;
    } else if (!admin && b.action === 'cancel') {
      await db(`orders?id=${eq(+b.id)}&user_id=${eq(uid)}&status=eq.awaiting`, 'PATCH', { status: 'cancelled' });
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
    } else if (admin && b.action === 'delChat') {
      const owner = s(b.uid, 80);
      if (owner) await db(`messages?user_id=${eq(owner)}`, 'DELETE');
    } else if (admin && b.action === 'delUser') {
      await db(`messages?user_id=${eq(s(b.uid, 80))}`, 'DELETE');
      await db(`users?id=${eq(s(b.uid, 80))}`, 'DELETE');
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

    const mine = admin ? '' : `&user_id=${eq(uid)}`;
    const [orders, msgs, users] = await Promise.all([
      db(`orders?select=*&order=id.desc&limit=1000${mine}`),
      db(`messages?select=*&order=id.desc&limit=1000${mine}`),
      admin ? db('users?select=*&limit=1000') : [me]
    ]);
    return res.status(200).json({
      created,
      users: users.map(client),
      orders: orders.map(o => ({
        id: o.id, uid: o.user_id, items: o.items, total: +o.total, place: o.place, comment: o.comment,
        status: o.status, created: Date.parse(o.created_at), note: admin ? o.note : ''
      })),
      msgs: msgs.reverse().map(m => ({ id: m.id, uid: m.user_id, from: m.sender, text: m.text, seen: m.seen, ts: Date.parse(m.created_at) }))
    });
  } catch (e) {
    if (e.status) return res.status(e.status).json({ error: e.message });
    console.error(e.message);
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
};
