require('dotenv').config();

const express = require('express');
const session = require('express-session');
const MongoStore = require('connect-mongo');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const nodemailer = require('nodemailer');
const multer = require('multer');
const cloudinary = require('cloudinary').v2;
const { Readable } = require('node:stream');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const path = require('node:path');

const app = express();
const root = __dirname;
const production = process.env.NODE_ENV === 'production';
const port = Number(process.env.PORT) || 4173;
const mongoUri = process.env.MONGODB_URI;
const databaseName = process.env.MONGODB_DATABASE || 'roomvibe';
const sessionSecret = process.env.SESSION_SECRET;
const sameSiteOrigin = process.env.APP_ORIGIN;
const days = 24 * 60 * 60 * 1000;

if (production && (!mongoUri || !sessionSecret || sessionSecret.length < 32)) {
  throw new Error('MONGODB_URI and a SESSION_SECRET of at least 32 characters are required in production.');
}
if (!sessionSecret) console.warn('Using a temporary development session secret. Set SESSION_SECRET in .env.');

mongoose.connection.on('error', error => {
  console.error('MongoDB connection error:', error?.name || 'UnknownError');
});
mongoose.connection.on('disconnected', () => {
  console.error('MongoDB connection disconnected.');
});

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 60 },
  email: { type: String, required: true, lowercase: true, trim: true, unique: true, maxlength: 254 },
  passwordHash: { type: String, required: true, select: false },
  mode: { type: String, enum: ['seeker', 'provider'], default: 'seeker' },
  profile: {
    bio: { type: String, default: '', maxlength: 300 },
    location: { type: String, default: '', maxlength: 100 },
    budget: { type: String, default: '', maxlength: 50 },
    preferences: { type: [String], default: [] },
    showBudget: { type: Boolean, default: false },
    showLocation: { type: Boolean, default: false },
    showBio: { type: Boolean, default: false },
    showPreferences: { type: Boolean, default: false }
  },
  savedListings: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Listing' }],
  resetTokenHash: { type: String, select: false },
  resetTokenExpires: { type: Date, select: false }
}, { timestamps: true });

const listingSchema = new mongoose.Schema({
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  title: { type: String, required: true, trim: true, maxlength: 90 },
  description: { type: String, required: true, trim: true, maxlength: 1500 },
  area: { type: String, required: true, trim: true, maxlength: 100 },
  rent: { type: Number, required: true, min: 1, max: 1000000 },
  deposit: { type: Number, default: 0, min: 0, max: 1000000 },
  availableFrom: { type: String, default: 'Flexible move-in', maxlength: 40 },
  roomType: { type: String, enum: ['Private room', 'Shared room'], default: 'Private room' },
  bathroom: { type: String, default: 'Shared bath', maxlength: 40 },
  furnished: { type: Boolean, default: false },
  pets: { type: Boolean, default: false },
  amenities: { type: [String], default: [] },
  photos: { type: [String], default: [] }
}, { timestamps: true });

const connectionSchema = new mongoose.Schema({
  from: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  to: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  listing: { type: mongoose.Schema.Types.ObjectId, ref: 'Listing', required: true },
  status: { type: String, enum: ['sent', 'accepted', 'declined', 'cancelled'], default: 'sent' }
}, { timestamps: true });
connectionSchema.index({ from: 1, to: 1, listing: 1 }, { unique: true });

const messageSchema = new mongoose.Schema({
  connection: { type: mongoose.Schema.Types.ObjectId, ref: 'Connection', required: true, index: true },
  sender: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  text: { type: String, required: true, trim: true, maxlength: 2000 }
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Listing = mongoose.model('Listing', listingSchema);
const Connection = mongoose.model('Connection', connectionSchema);
const Message = mongoose.model('Message', messageSchema);

app.set('trust proxy', production ? 1 : false);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
  fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'], imgSrc: ["'self'", 'data:', 'https://images.unsplash.com', 'https://res.cloudinary.com'],
  connectSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"]
} } }));
app.use(express.json({ limit: '32kb' }));
app.use((req, _res, next) => { if (!req.body) req.body = {}; next(); });

let sessionHandler;
app.use((req, res, next) => sessionHandler(req, res, next));

app.use('/api', (req, res, next) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    const origin = req.get('origin');
    const expectedOrigin = sameSiteOrigin || `${req.protocol}://${req.get('host')}`;
    if (origin && origin !== expectedOrigin) return res.status(403).json({ error: 'Request origin is not allowed.' });
  }
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Too many attempts. Please wait a little and try again.' } });
const resetLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Please wait before requesting another reset link.' } });
const connectionLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 20, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Please wait before sending another connection request.' } });
const messageLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'You are sending messages too quickly. Please wait a moment.' } });
const validEmail = value => typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const validPassword = value => typeof value === 'string' && value.length >= 10 && value.length <= 128;
const cleanString = (value, max) => typeof value === 'string' ? value.trim().slice(0, max) : '';
const publicUser = user => ({ id: user.id, name: user.name, mode: user.mode, profile: user.profile });
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Please sign in to continue.' });
  next();
}
function asyncRoute(handler) { return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next); }
const requireProvider = asyncRoute(async (req, res, next) => {
  const user = await User.findById(req.session.userId).select('mode');
  if (!user) return res.status(401).json({ error: 'Please sign in again.' });
  if (user.mode !== 'provider') return res.status(403).json({ error: 'Switch to Room Provider mode to manage room listings.' });
  next();
});

app.get('/api/health', asyncRoute(async (_req, res) => {
  if (mongoose.connection.readyState !== 1 || mongoose.connection.name !== databaseName) return res.status(503).json({ status: 'database_unavailable' });
  res.json({ status: 'ok' });
}));

app.get('/api/health/db', (_req, res) => {
  if (mongoose.connection.readyState !== 1 || mongoose.connection.name !== databaseName) {
    return res.status(503).json({ success: false, message: 'MongoDB connection unavailable', database: databaseName });
  }
  res.json({ success: true, message: 'MongoDB connected successfully', database: mongoose.connection.name });
});

app.post('/api/auth/register', authLimiter, asyncRoute(async (req, res) => {
  const name = cleanString(req.body.name, 60);
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = req.body.password;
  if (name.length < 2 || !validEmail(email) || !validPassword(password)) return res.status(400).json({ error: 'Enter a name, a valid email, and a password with at least 10 characters.' });
  if (await User.exists({ email })) return res.status(409).json({ error: 'An account with that email already exists. Try signing in instead.' });
  const user = await User.create({ name, email, passwordHash: await bcrypt.hash(password, 12) });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start your session. Please try again.' });
    req.session.userId = user.id;
    res.status(201).json({ user: { ...publicUser(user), email: user.email } });
  });
}));

app.post('/api/auth/login', authLimiter, asyncRoute(async (req, res) => {
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = req.body.password;
  if (!validEmail(email) || typeof password !== 'string') return res.status(400).json({ error: 'Enter your email and password.' });
  const user = await User.findOne({ email }).select('+passwordHash');
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start your session. Please try again.' });
    req.session.userId = user.id;
    res.json({ user: { ...publicUser(user), email: user.email } });
  });
}));

app.post('/api/auth/logout', requireAuth, (req, res) => req.session.destroy(err => {
  if (err) return res.status(500).json({ error: 'Could not sign out. Please try again.' });
  res.clearCookie('roomvibe.sid', { httpOnly: true, secure: production, sameSite: 'lax' });
  res.json({ ok: true });
}));

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 8 }, fileFilter: (_req, file, cb) => {
  if (!['image/jpeg', 'image/png', 'image/webp', 'image/avif'].includes(file.mimetype)) return cb(new Error('Use JPG, PNG, WebP or AVIF room photos.'));
  cb(null, true);
} });
const uploadsLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false });
app.post('/api/uploads', requireAuth, requireProvider, uploadsLimiter, upload.array('photos', 8), asyncRoute(async (req, res) => {
  if (!process.env.CLOUDINARY_CLOUD_NAME || !process.env.CLOUDINARY_API_KEY || !process.env.CLOUDINARY_API_SECRET) return res.status(503).json({ error: 'Photo uploads are not configured yet. Add Cloudinary credentials to the server environment.' });
  cloudinary.config({ cloud_name: process.env.CLOUDINARY_CLOUD_NAME, api_key: process.env.CLOUDINARY_API_KEY, api_secret: process.env.CLOUDINARY_API_SECRET, secure: true });
  const urls = await Promise.all((req.files || []).map(file => new Promise((resolve, reject) => {
    const b=file.buffer;
    const jpeg=b[0]===0xff&&b[1]===0xd8&&b[2]===0xff;
    const png=b.subarray(0,8).equals(Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]));
    const webp=b.subarray(0,4).toString()==='RIFF'&&b.subarray(8,12).toString()==='WEBP';
    const avif=b.subarray(4,12).toString().includes('ftyp')&&/avif|avis/.test(b.subarray(8,16).toString());
    if(!(jpeg||png||webp||avif))return reject(new Error('The selected file is not a supported image.'));
    const stream = cloudinary.uploader.upload_stream({ folder: 'roomvibe/listings', resource_type: 'image', transformation: [{ width: 1800, height: 1400, crop: 'limit', quality: 'auto', fetch_format: 'auto' }] }, (error, result) => error ? reject(error) : resolve(result.secure_url));
    Readable.from(file.buffer).pipe(stream);
  })));
  res.json({ photos: urls });
}));

app.get('/api/me', requireAuth, asyncRoute(async (req, res) => {
  const user = await User.findById(req.session.userId);
  if (!user) return res.status(401).json({ error: 'Please sign in again.' });
  res.json({ user: { ...publicUser(user), email: user.email } });
}));

app.patch('/api/me', requireAuth, asyncRoute(async (req, res) => {
  const allowed = {};
  if (req.body.name !== undefined) {
    const name = cleanString(req.body.name, 60);
    if (name.length < 2) return res.status(400).json({ error: 'Name must be at least 2 characters.' });
    allowed.name = name;
  }
  if (req.body.mode !== undefined) {
    if (!['seeker', 'provider'].includes(req.body.mode)) return res.status(400).json({ error: 'Choose a valid account mode.' });
    allowed.mode = req.body.mode;
  }
  if (req.body.profile !== undefined) {
    const p = req.body.profile;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return res.status(400).json({ error: 'Profile details are invalid.' });
    allowed.profile = {
      bio: cleanString(p.bio, 300), location: cleanString(p.location, 100), budget: cleanString(p.budget, 50),
      preferences: Array.isArray(p.preferences) ? p.preferences.slice(0, 12).map(x => cleanString(x, 40)).filter(Boolean) : [],
      showBudget: p.showBudget === true, showLocation: p.showLocation === true, showBio: p.showBio === true, showPreferences: p.showPreferences === true
    };
  }
  const user = await User.findByIdAndUpdate(req.session.userId, { $set: allowed }, { new: true, runValidators: true });
  if (!user) return res.status(401).json({ error: 'Please sign in again.' });
  res.json({ user: { ...publicUser(user), email: user.email } });
}));

app.patch('/api/me/password', requireAuth, asyncRoute(async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!validPassword(newPassword)) return res.status(400).json({ error: 'New password must be 10–128 characters.' });
  const user = await User.findById(req.session.userId).select('+passwordHash');
  if (!user || !(await bcrypt.compare(String(currentPassword || ''), user.passwordHash))) return res.status(401).json({ error: 'Current password is incorrect.' });
  user.passwordHash = await bcrypt.hash(newPassword, 12);
  await user.save();
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Password changed, but the session could not be refreshed. Please sign in again.' });
    req.session.userId = user.id;
    res.json({ ok: true });
  });
}));

function mailerConfigured() { return Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS); }
app.post('/api/password/reset-request', resetLimiter, asyncRoute(async (req, res) => {
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  if (!validEmail(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (!mailerConfigured()) return res.status(503).json({ error: 'Password reset email is not configured yet. Add the SMTP settings from .env.example to enable it.' });
  const user = await User.findOne({ email });
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    user.resetTokenHash = crypto.createHash('sha256').update(token).digest('hex');
    user.resetTokenExpires = new Date(Date.now() + 30 * 60 * 1000);
    await user.save();
    const base = (sameSiteOrigin || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
    const url = `${base}/?reset=${encodeURIComponent(token)}`;
    const transport = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT) || 587, secure: process.env.SMTP_SECURE === 'true', auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    try {
      await transport.sendMail({ from: process.env.MAIL_FROM || process.env.SMTP_USER, to: user.email, subject: 'Reset your RoomVibe password', text: `Use this one-time link within 30 minutes to choose a new password:\n\n${url}\n\nIf you did not request this, you can ignore this email.` });
    } catch (error) {
      user.resetTokenHash = undefined; user.resetTokenExpires = undefined; await user.save();
      console.error('Password reset email delivery failed:', error.message);
      return res.status(503).json({ error: 'We could not send the reset email right now. Please try again later.' });
    }
  }
  res.json({ message: 'If an account exists for that email, a password reset link will arrive shortly.' });
}));

app.post('/api/password/reset', resetLimiter, asyncRoute(async (req, res) => {
  const { token, password } = req.body;
  if (typeof token !== 'string' || !validPassword(password)) return res.status(400).json({ error: 'The reset link or new password is invalid.' });
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const user = await User.findOne({ resetTokenHash: hash, resetTokenExpires: { $gt: new Date() } }).select('+resetTokenHash +resetTokenExpires');
  if (!user) return res.status(400).json({ error: 'This reset link is invalid or has expired. Request a new link.' });
  user.passwordHash = await bcrypt.hash(password, 12);
  user.resetTokenHash = undefined; user.resetTokenExpires = undefined;
  await user.save();
  res.json({ ok: true });
}));

function listingInput(body) {
  const title = cleanString(body.title, 90), description = cleanString(body.description, 1500), area = cleanString(body.area, 100);
  const rent = Number(body.rent), deposit = body.deposit === '' || body.deposit == null ? 0 : Number(body.deposit);
  if (title.length < 5 || description.length < 20 || area.length < 2 || !Number.isFinite(rent) || rent < 1 || rent > 1000000 || !Number.isFinite(deposit) || deposit < 0 || deposit > 1000000) return null;
  const photos = Array.isArray(body.photos) ? body.photos.slice(0, 8).map(x => cleanString(x, 500)).filter(x => { try { return new URL(x).protocol === 'https:' } catch { return false } }) : [];
  return { title, description, area, rent, deposit, availableFrom: cleanString(body.availableFrom || 'Flexible move-in', 40), roomType: ['Private room', 'Shared room'].includes(body.roomType) ? body.roomType : 'Private room', bathroom: cleanString(body.bathroom || 'Shared bath', 40), furnished: body.furnished === true, pets: body.pets === true, amenities: Array.isArray(body.amenities) ? body.amenities.slice(0, 20).map(x => cleanString(x, 40)).filter(Boolean) : [], photos };
}
const roomShape = r => ({ id: r.id, ownerId: String(r.owner?._id || r.owner), title: r.title, description: r.description, area: r.area, rent: r.rent, deposit: r.deposit, availableFrom: r.availableFrom, roomType: r.roomType, bathroom: r.bathroom, furnished: r.furnished, pets: r.pets, amenities: r.amenities, photos: r.photos, host: r.owner?.name || '', hostMode: r.owner?.mode || 'provider', hostLocation: r.owner?.profile?.showLocation ? r.owner.profile.location : '', createdAt: r.createdAt });
const populatedListings = query => query.populate({ path: 'owner', select: 'name mode profile.location' });
app.get('/api/listings', asyncRoute(async (_req, res) => {
  const rows = await populatedListings(Listing.find({}).sort({ createdAt: -1 }).limit(100));
  res.json({ listings: rows.map(roomShape) });
}));
app.get('/api/listings/mine', requireAuth, asyncRoute(async (req, res) => {
  const rows = await Listing.find({ owner: req.session.userId }).sort({ createdAt: -1 });
  res.json({ listings: rows.map(roomShape) });
}));
app.post('/api/listings', requireAuth, requireProvider, asyncRoute(async (req, res) => {
  const data = listingInput(req.body);
  if (!data) return res.status(400).json({ error: 'Check the title, description, area and rent, then try again.' });
  const listing = await Listing.create({ ...data, owner: req.session.userId });
  const row = await populatedListings(Listing.findById(listing.id));
  res.status(201).json({ listing: roomShape(row) });
}));
app.patch('/api/listings/:id', requireAuth, requireProvider, asyncRoute(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'Listing not found.' });
  const data = listingInput(req.body);
  if (!data) return res.status(400).json({ error: 'Check the title, description, area and rent, then try again.' });
  const listing = await Listing.findOneAndUpdate({ _id: req.params.id, owner: req.session.userId }, { $set: data }, { new: true, runValidators: true });
  if (!listing) return res.status(404).json({ error: 'Listing not found.' });
  res.json({ listing: roomShape(listing) });
}));
app.delete('/api/listings/:id', requireAuth, requireProvider, asyncRoute(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'Listing not found.' });
  const listing = await Listing.findOneAndDelete({ _id: req.params.id, owner: req.session.userId });
  if (!listing) return res.status(404).json({ error: 'Listing not found.' });
  await User.updateMany({ savedListings: listing._id }, { $pull: { savedListings: listing._id } });
  res.json({ ok: true });
}));

app.get('/api/profiles/:id', asyncRoute(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(404).json({ error: 'Profile not found.' });
  const user = await User.findById(req.params.id);
  if (!user) return res.status(404).json({ error: 'Profile not found.' });
  res.json({ profile: { id: user.id, name: user.name, mode: user.mode, ...(user.profile.showBio ? { bio: user.profile.bio } : {}), ...(user.profile.showLocation ? { location: user.profile.location } : {}), ...(user.profile.showPreferences ? { preferences: user.profile.preferences } : {}), ...(user.profile.showBudget ? { budget: user.profile.budget } : {}) } });
}));

app.get('/api/saved', requireAuth, asyncRoute(async (req, res) => {
  const user = await User.findById(req.session.userId).populate({ path: 'savedListings', populate: { path: 'owner', select: 'name mode profile.location' } });
  res.json({ listings: (user?.savedListings || []).filter(Boolean).map(roomShape) });
}));
app.put('/api/saved/:id', requireAuth, asyncRoute(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id) || !(await Listing.exists({ _id: req.params.id }))) return res.status(404).json({ error: 'Listing not found.' });
  await User.updateOne({ _id: req.session.userId }, { $addToSet: { savedListings: req.params.id } });
  res.json({ ok: true });
}));
app.delete('/api/saved/:id', requireAuth, asyncRoute(async (req, res) => {
  await User.updateOne({ _id: req.session.userId }, { $pull: { savedListings: req.params.id } });
  res.json({ ok: true });
}));

app.post('/api/connections', requireAuth, connectionLimiter, asyncRoute(async (req, res) => {
  const listingId = req.body.listingId;
  if (!mongoose.isValidObjectId(listingId)) return res.status(400).json({ error: 'Choose a valid listing.' });
  const listing = await Listing.findById(listingId);
  if (!listing) return res.status(404).json({ error: 'Listing not found.' });
  if (String(listing.owner) === req.session.userId) return res.status(400).json({ error: 'You cannot connect to yourself.' });
  const existing = await Connection.findOne({ from: req.session.userId, to: listing.owner, listing: listing._id });
  if (existing) return res.status(409).json({ error: 'You already have a request for this listing.' });
  try {
    const connection = await Connection.create({ from: req.session.userId, to: listing.owner, listing: listing._id });
    res.status(201).json({ connection: { id: connection.id, status: connection.status } });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: 'You already have a request for this listing.' });
    throw error;
  }
}));
app.get('/api/connections', requireAuth, asyncRoute(async (req, res) => {
  const rows = await Connection.find({ $or: [{ from: req.session.userId }, { to: req.session.userId }] }).sort({ updatedAt: -1 }).populate('from', 'name profile.location profile.showLocation').populate('to', 'name profile.location profile.showLocation').populate('listing', 'title area rent');
  res.json({ connections: rows.map(c => { const incoming=String(c.to?._id)===req.session.userId; const person=incoming?c.from:c.to; return { id:c.id,status:c.status,incoming,person:person?.name,location:person?.profile?.showLocation?person.profile.location:'',listing:c.listing?{id:c.listing.id,title:c.listing.title,area:c.listing.area,rent:c.listing.rent}:null,createdAt:c.createdAt } }) });
}));
app.patch('/api/connections/:id', requireAuth, asyncRoute(async (req, res) => {
  const { status } = req.body;
  if (!['accepted', 'declined', 'cancelled'].includes(status) || !mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Choose a valid connection action.' });
  const c = await Connection.findById(req.params.id);
  if (!c) return res.status(404).json({ error: 'Connection not found.' });
  const userId = req.session.userId;
  const isIncoming = String(c.to) === userId;
  const isOutgoing = String(c.from) === userId;
  const allowed = status === 'cancelled' ? isOutgoing && c.status === 'sent' : isIncoming && c.status === 'sent';
  if (!allowed) return res.status(403).json({ error: 'You cannot make that change to this connection.' });
  c.status = status; await c.save();
  res.json({ connection: { id: c.id, status: c.status } });
}));

async function getAcceptedConnection(req) {
  if (!mongoose.isValidObjectId(req.params.id)) return null;
  return Connection.findOne({ _id: req.params.id, status: 'accepted', $or: [{ from: req.session.userId }, { to: req.session.userId }] });
}
app.get('/api/connections/:id/messages', requireAuth, asyncRoute(async (req, res) => {
  const connection = await getAcceptedConnection(req);
  if (!connection) return res.status(403).json({ error: 'Messaging is available only to accepted connections.' });
  const rows = await Message.find({ connection: connection._id }).sort({ createdAt: 1 }).limit(500).populate('sender', 'name');
  res.json({ messages: rows.map(m => ({ id: m.id, text: m.text, senderId: m.sender.id, senderName: m.sender.name, createdAt: m.createdAt })) });
}));
app.post('/api/connections/:id/messages', requireAuth, messageLimiter, asyncRoute(async (req, res) => {
  const connection = await getAcceptedConnection(req);
  if (!connection) return res.status(403).json({ error: 'Messaging is available only to accepted connections.' });
  const text = cleanString(req.body.text, 2000);
  if (!text) return res.status(400).json({ error: 'Write a message before sending.' });
  const message = await Message.create({ connection: connection._id, sender: req.session.userId, text });
  res.status(201).json({ message: { id: message.id, text: message.text, senderId: message.sender, createdAt: message.createdAt } });
}));

app.use(['/server.js', '/package.json', '/package-lock.json', '/README.md', '/.env', '/.env.example', '/render.yaml'], (_req, res) => res.status(404).end());
app.use(express.static(root, { index: 'index.html', dotfiles: 'deny', etag: true, maxAge: production ? '1h' : 0, setHeaders(res, filePath) { if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache'); } }));
app.use('/api', (_req, res) => res.status(404).json({ error: 'That API route was not found.' }));
app.use((error, _req, res, _next) => {
  console.error('Request failed:', error?.name || 'Error');
  if (res.headersSent) return;
  if (error.name === 'ValidationError' || error.name === 'CastError' || error instanceof multer.MulterError || ['Use JPG, PNG, WebP or AVIF room photos.', 'The selected file is not a supported image.'].includes(error.message)) return res.status(400).json({ error: 'Some submitted details are invalid. Use an image under 5 MB in JPG, PNG, WebP or AVIF format.' });
  if (error.code === 11000) return res.status(409).json({ error: 'An account with that email already exists.' });
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

async function connectDatabase() {
  if (!mongoUri?.trim()) throw new Error('MONGODB_URI is missing. Set it in the ignored .env file before starting RoomVibe.');
  try {
    await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 10000 });
  } catch {
    throw new Error('MongoDB connection failed. Check the Atlas URI, database user/password, IP allowlist, DNS/SRV resolution, and network access. The URI was not logged.');
  }
  if (mongoose.connection.name !== databaseName) {
    await mongoose.disconnect();
    throw new Error(`MONGODB_URI must select the "${databaseName}" database.`);
  }
  console.log(`MongoDB connected successfully to database "${mongoose.connection.name}".`);
}

async function start() {
  await connectDatabase();
  sessionHandler = session({
    name: 'roomvibe.sid',
    secret: sessionSecret || crypto.randomBytes(32).toString('hex'),
    store: MongoStore.create({ client: mongoose.connection.getClient(), collectionName: 'sessions', ttl: 7 * 24 * 60 * 60 }),
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: { httpOnly: true, secure: production, sameSite: 'lax', maxAge: days * 7 }
  });
  app.listen(port, '0.0.0.0', () => console.log(`RoomVibe is running on port ${port}`));
}
start().catch(error => {
  console.error('RoomVibe could not start:', error.message);
  process.exitCode = 1;
});
