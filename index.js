const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'stroyservis_secret_key_change_in_prod';

// ─── DB ──────────────────────────────────────────────────
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

// ─── Middleware ──────────────────────────────────────────
app.use(cors({ origin: '*' }));
app.use(express.json());

// Auth middleware
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Токен не предоставлен' });
  }
  try {
    req.user = jwt.verify(auth.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Токен недействителен' });
  }
}

function adminMiddleware(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Доступ запрещён' });
  next();
}

// ─── AUTH ROUTES ─────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, phone } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: 'Заполните все поля' });
    if (password.length < 6) return res.status(400).json({ error: 'Пароль должен быть не менее 6 символов' });

    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [email.toLowerCase()]);
    if (exists.rows.length > 0) return res.status(400).json({ error: 'Email уже используется' });

    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (name, email, password_hash, phone, role) VALUES ($1, $2, $3, $4, $5) RETURNING id, name, email, role',
      [name, email.toLowerCase(), hash, phone || null, 'user']
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Заполните все поля' });

    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()]);
    if (result.rows.length === 0) return res.status(401).json({ error: 'Неверный e-mail или пароль' });

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Неверный e-mail или пароль' });

    const token = jwt.sign({ id: user.id, email: user.email, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role, phone: user.phone } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.get('/api/auth/me', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT id, name, email, phone, role, created_at FROM users WHERE id = $1', [req.user.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Пользователь не найден' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// ─── PRODUCTS ROUTES ─────────────────────────────────────
app.get('/api/products', async (req, res) => {
  try {
    const { cat, q, sort, limit = 50, offset = 0 } = req.query;
    let sql = 'SELECT * FROM products WHERE 1=1';
    const params = [];

    if (cat) { params.push(cat); sql += ` AND category = $${params.length}`; }
    if (q) {
      params.push(`%${q.toLowerCase()}%`);
      sql += ` AND (LOWER(name) LIKE $${params.length} OR LOWER(code) LIKE $${params.length})`;
    }

    const orderMap = { price_asc: 'price ASC', price_desc: 'price DESC', rating: 'rating DESC', name: 'name ASC' };
    sql += ` ORDER BY ${orderMap[sort] || 'id ASC'}`;

    params.push(parseInt(limit)); sql += ` LIMIT $${params.length}`;
    params.push(parseInt(offset)); sql += ` OFFSET $${params.length}`;

    const result = await pool.query(sql, params);

    // Count
    let countSql = 'SELECT COUNT(*) FROM products WHERE 1=1';
    const countParams = [];
    if (cat) { countParams.push(cat); countSql += ` AND category = $${countParams.length}`; }
    if (q) { countParams.push(`%${q.toLowerCase()}%`); countSql += ` AND (LOWER(name) LIKE $${countParams.length} OR LOWER(code) LIKE $${countParams.length})`; }
    const countResult = await pool.query(countSql, countParams);

    res.json({ products: result.rows, total: parseInt(countResult.rows[0].count) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка загрузки товаров' });
  }
});

app.get('/api/products/:id', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM products WHERE id = $1', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// Admin: create product
app.post('/api/products', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const { name, category, price, old_price, code, rating, reviews, badge, img } = req.body;
    if (!name || !category || !price || !code) return res.status(400).json({ error: 'Заполните обязательные поля' });

    const result = await pool.query(
      'INSERT INTO products (name, category, price, old_price, code, rating, reviews, badge, img) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *',
      [name, category, price, old_price || null, code, rating || 0, reviews || 0, badge || null, img || null]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Ошибка создания товара' });
  }
});

// Admin: update product
app.put('/api/products/:id', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const { name, category, price, old_price, code, rating, reviews, badge, img } = req.body;
    const result = await pool.query(
      'UPDATE products SET name=$1, category=$2, price=$3, old_price=$4, code=$5, rating=$6, reviews=$7, badge=$8, img=$9, updated_at=NOW() WHERE id=$10 RETURNING *',
      [name, category, price, old_price || null, code, rating, reviews, badge || null, img || null, req.params.id]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка обновления товара' });
  }
});

// Admin: delete product
app.delete('/api/products/:id', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM products WHERE id = $1 RETURNING id', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Товар не найден' });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Ошибка удаления товара' });
  }
});

// ─── ORDERS ROUTES ────────────────────────────────────────
app.post('/api/orders', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const { items, delivery_address, delivery_method, payment_method, comment } = req.body;
    if (!items || items.length === 0) return res.status(400).json({ error: 'Корзина пуста' });

    await client.query('BEGIN');
    const total = items.reduce((sum, i) => sum + i.price * i.qty, 0);
    const orderResult = await client.query(
      'INSERT INTO orders (user_id, total, delivery_address, delivery_method, payment_method, comment, status) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *',
      [req.user.id, total, delivery_address, delivery_method || 'courier', payment_method || 'card', comment || null, 'pending']
    );
    const order = orderResult.rows[0];

    for (const item of items) {
      await client.query(
        'INSERT INTO order_items (order_id, product_id, product_name, price, qty) VALUES ($1,$2,$3,$4,$5)',
        [order.id, item.id, item.name, item.price, item.qty]
      );
    }

    await client.query('COMMIT');
    res.status(201).json({ order_id: order.id, total: order.total, status: order.status });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Ошибка оформления заказа' });
  } finally {
    client.release();
  }
});

app.get('/api/orders', authMiddleware, async (req, res) => {
  try {
    const ordersResult = await pool.query(
      'SELECT * FROM orders WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id]
    );
    const orders = ordersResult.rows;

    // Attach items to each order
    for (const order of orders) {
      const items = await pool.query('SELECT * FROM order_items WHERE order_id = $1', [order.id]);
      order.items = items.rows;
    }
    res.json(orders);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка загрузки заказов' });
  }
});

app.get('/api/orders/:id', authMiddleware, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Заказ не найден' });
    const order = result.rows[0];
    const items = await pool.query('SELECT * FROM order_items WHERE order_id = $1', [order.id]);
    order.items = items.rows;
    res.json(order);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// Admin: all orders + update status
app.get('/api/admin/orders', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT o.*, u.name as user_name, u.email as user_email FROM orders o LEFT JOIN users u ON o.user_id = u.id ORDER BY o.created_at DESC'
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.put('/api/admin/orders/:id/status', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const { status } = req.body;
    const valid = ['pending', 'confirmed', 'shipped', 'delivered', 'cancelled'];
    if (!valid.includes(status)) return res.status(400).json({ error: 'Неверный статус' });
    const result = await pool.query('UPDATE orders SET status=$1 WHERE id=$2 RETURNING *', [status, req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Заказ не найден' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// ─── MASTERS ROUTES ───────────────────────────────────────
app.get('/api/masters', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM masters WHERE active = true ORDER BY rating DESC');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Ошибка загрузки мастеров' });
  }
});

// ─── Health check ─────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', time: new Date().toISOString() });
});

app.listen(PORT, () => console.log(`СтройСервис API запущен на порту ${PORT}`));
