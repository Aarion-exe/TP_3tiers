require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Sequelize, DataTypes } = require('sequelize');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(express.json());

// ── Rate Limiting ──────────────────────────────────────────────
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutem
  max: 100,                  // max 100 requêtes par IP
  message: { error: 'Trop de requêtes, réessaie plus tard.' }
});
app.use(limiter);

// ── Connexion BDD via Sequelize (ORM) ─────────────────────────
const sequelize = new Sequelize(
  process.env.DB_NAME,
  process.env.DB_USER,
  process.env.DB_PASS,
  {
    host: process.env.DB_HOST,
    dialect: 'postgres',
    logging: false,
  }
);

// ── Modèle User ───────────────────────────────────────────────
const User = sequelize.define('User', {
  email: { type: DataTypes.STRING, unique: true, allowNull: false },
  password: { type: DataTypes.STRING, allowNull: false },
}, { tableName: 'users' });

// ── Middleware vérification JWT ───────────────────────────────
function authMiddleware(req, res, next) {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token manquant' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalide ou expiré' });
  }
}

// ── CRUD Users ────────────────────────────────────────────────

// CREATE - Inscription
app.post('/api/register', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Champs manquants' });
  const existing = await User.findOne({ where: { email } });
  if (existing) return res.status(409).json({ error: 'Utilisateur déjà existant' });
  const hashed = await bcrypt.hash(password, 10); // Hachage du mot de passe
  const user = await User.create({ email, password: hashed });
  res.status(201).json({ message: 'Inscription réussie', userId: user.id });
});

// LOGIN - Connexion + JWT avec expiration
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ where: { email } });
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable' });
  const valid = await bcrypt.compare(password, user.password);
  if (!valid) return res.status(401).json({ error: 'Mot de passe incorrect' });
  const token = jwt.sign({ id: user.id, email }, process.env.JWT_SECRET, { expiresIn: '1h' });
  res.json({ message: 'Connexion réussie', token });
});

// READ - Lire tous les utilisateurs (protégé)
app.get('/api/users', authMiddleware, async (req, res) => {
  const users = await User.findAll({ attributes: ['id', 'email', 'createdAt'] });
  res.json(users);
});

// READ - Lire un utilisateur par ID (protégé)
app.get('/api/users/:id', authMiddleware, async (req, res) => {
  const user = await User.findByPk(req.params.id, { attributes: ['id', 'email', 'createdAt'] });
  if (!user) return res.status(404).json({ error: 'Introuvable' });
  res.json(user);
});

// UPDATE - Modifier un utilisateur (protégé)
app.put('/api/users/:id', authMiddleware, async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findByPk(req.params.id);
  if (!user) return res.status(404).json({ error: 'Introuvable' });
  if (email) user.email = email;
  if (password) user.password = await bcrypt.hash(password, 10);
  await user.save();
  res.json({ message: 'Utilisateur mis à jour' });
});

// DELETE - Supprimer un utilisateur (protégé)
app.delete('/api/users/:id', authMiddleware, async (req, res) => {
  const deleted = await User.destroy({ where: { id: req.params.id } });
  if (!deleted) return res.status(404).json({ error: 'Introuvable' });
  res.json({ message: 'Utilisateur supprimé' });
});

// ── Démarrage ─────────────────────────────────────────────────
sequelize.sync({ force: false }).then(() => {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`Backend lancé sur le port ${port}`));
});