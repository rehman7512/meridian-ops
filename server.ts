import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { z } from 'zod';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load firebase-applet-config.json safely
const configPath = path.resolve(__dirname, 'firebase-applet-config.json');
let firebaseProjectId = process.env.FIREBASE_PROJECT_ID || '';
if (fs.existsSync(configPath)) {
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    if (raw && typeof raw.projectId === 'string' && raw.projectId !== 'remixed-project-id') {
      firebaseProjectId = raw.projectId;
    }
  } catch (err) {
    console.error('Failed to parse firebase-applet-config.json:', err);
  }
}

// Initialize Firebase Admin SDK strictly with projectId for IAM-free ID token verification
const adminApp = getApps().length
  ? getApp()
  : initializeApp(firebaseProjectId ? { projectId: firebaseProjectId } : undefined);
const adminAuth = getAuth(adminApp);

const AUTHORIZED_CEO_EMAIL = (process.env.AUTHORIZED_CEO_EMAIL || 'arehman032003@gmail.com')
  .trim()
  .toLowerCase();

function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  const visible = local.slice(0, 2);
  return `${visible}${'*'.repeat(Math.max(2, local.length - 2))}@${domain}`;
}

function isSafeHttpUrl(url: string): boolean {
  if (!url) return true;
  if (url.startsWith('/src/assets/')) return true;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

const safeOptionalUrl = z
  .string()
  .max(600)
  .refine(isSafeHttpUrl, { message: 'Only http:// and https:// URLs are permitted.' });

const idPattern = /^[a-zA-Z0-9_-]+$/;

interface VerifiedUser {
  uid: string;
  email: string;
  emailVerified: boolean;
}

interface AuthedRequest extends Request {
  user?: VerifiedUser;
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = header.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Missing authentication token.' });
    return;
  }
  try {
    const decoded = await adminAuth.verifyIdToken(token);
    req.user = {
      uid: decoded.uid,
      email: (decoded.email || '').trim().toLowerCase(),
      emailVerified: Boolean(decoded.email_verified),
    };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication token.' });
  }
}

function requireCeo(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (!req.user.emailVerified || req.user.email !== AUTHORIZED_CEO_EMAIL) {
    res.status(403).json({
      error: 'Administrator authorization required. Only the verified CEO account can access this resource.',
    });
    return;
  }
  next();
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Security headers suitable for AI Studio iframe preview
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// ------------------------------------------------------------------
// Public Portal & Authorization Gate Endpoints
// ------------------------------------------------------------------
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'zecoda-traders-api' });
});

app.get('/api/config/portal', (_req, res) => {
  res.json({
    authorizedCeoEmailMasked: maskEmail(AUTHORIZED_CEO_EMAIL),
    publicRegistrationDisabled: true,
    projectId: firebaseProjectId,
  });
});

app.post('/api/auth/check-ceo-email', (req, res) => {
  const schema = z.object({ email: z.string().trim().email().max(180) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  const matches = parsed.data.email.toLowerCase() === AUTHORIZED_CEO_EMAIL;
  res.json({
    authorized: matches,
    message: matches
      ? 'Email matches the authorized CEO account.'
      : 'Public registration is disabled. Only the authorized CEO email address may register an administrator account.',
  });
});

// ------------------------------------------------------------------
// Authenticated Session Verification Endpoint
// ------------------------------------------------------------------
app.get('/api/auth/session', requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const isAuthorizedCeo = user.emailVerified && user.email === AUTHORIZED_CEO_EMAIL;
  res.json({
    uid: user.uid,
    email: user.email,
    emailVerified: user.emailVerified,
    isAuthorizedCeo,
    expectedRole: isAuthorizedCeo ? 'ceo' : 'employee',
  });
});

// ------------------------------------------------------------------
// CEO-Only Protected Validation & Security Endpoints
// ------------------------------------------------------------------
app.get('/api/ceo/security-status', requireAuth, requireCeo, (_req: AuthedRequest, res: Response) => {
  res.json({
    projectId: firebaseProjectId,
    authorizedCeoEmail: AUTHORIZED_CEO_EMAIL,
    publicRegistrationDisabled: true,
    backendTokenVerification: 'active',
    firestoreRulesEnforced: true,
    adminProvisioningMode: 'isolated_secondary_client_with_verified_rules',
  });
});

const createEmployeeSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(180),
  employeeId: z.string().trim().min(2).max(40).regex(idPattern, 'Employee ID may only contain letters, numbers, hyphens, and underscores.'),
  department: z.string().trim().min(1).max(80),
  designation: z.string().trim().min(1).max(80),
  contactNumber: z.string().trim().max(40).default(''),
  inviteMethod: z.enum(['password', 'invite_email']),
  passwordLength: z.number().int().min(0).max(128).optional(),
});

app.post('/api/ceo/validate-employee', requireAuth, requireCeo, (req: AuthedRequest, res: Response) => {
  const parsed = createEmployeeSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: parsed.error.issues[0]?.message || 'Invalid employee details.',
      issues: parsed.error.issues,
    });
    return;
  }

  const normalizedEmail = parsed.data.email.toLowerCase();
  if (normalizedEmail === AUTHORIZED_CEO_EMAIL) {
    res.status(400).json({
      error: 'The authorized CEO email cannot be registered as an employee account.',
    });
    return;
  }

  if (parsed.data.inviteMethod === 'password' && (parsed.data.passwordLength ?? 0) < 8) {
    res.status(400).json({
      error: 'Temporary password must be at least 8 characters long.',
    });
    return;
  }

  // Never log, store, or echo password material
  res.json({
    approved: true,
    sanitized: {
      fullName: parsed.data.fullName,
      email: normalizedEmail,
      employeeId: parsed.data.employeeId,
      department: parsed.data.department,
      designation: parsed.data.designation,
      contactNumber: parsed.data.contactNumber,
      inviteMethod: parsed.data.inviteMethod,
      role: 'employee',
      status: 'active',
    },
  });
});

const validateAssetSchema = z.object({
  title: z.string().trim().min(2).max(160),
  url: safeOptionalUrl,
  visibility: z.enum(['all', 'selected']),
  sharedWithIds: z.array(z.string().regex(idPattern)).max(50),
});

app.post('/api/ceo/validate-asset', requireAuth, requireCeo, (req: AuthedRequest, res: Response) => {
  const parsed = validateAssetSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid asset payload.' });
    return;
  }
  res.json({ approved: true, sanitized: parsed.data });
});

const validateTaskSchema = z.object({
  title: z.string().trim().min(2).max(160),
  description: z.string().trim().max(2500),
  priority: z.enum(['low', 'medium', 'high', 'urgent']),
  assigneeId: z.string().trim().regex(idPattern),
  dueDate: z.string().trim().max(32),
  referenceUrl: safeOptionalUrl.default(''),
});

app.post('/api/ceo/validate-task', requireAuth, requireCeo, (req: AuthedRequest, res: Response) => {
  const parsed = validateTaskSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid task payload.' });
    return;
  }
  res.json({ approved: true, sanitized: parsed.data });
});

// ------------------------------------------------------------------
// Employee-Only Protected Validation Endpoints
// ------------------------------------------------------------------
const submissionSchema = z.object({
  taskId: z.string().trim().regex(idPattern),
  status: z.enum(['in_progress', 'submitted']),
  submissionReport: z.string().trim().max(4000),
  submissionLinks: z.array(z.string().trim().max(500).refine(isSafeHttpUrl, 'Only http/https links allowed.')).max(10),
  submissionAttachments: z
    .array(
      z.object({
        name: z.string().trim().min(1).max(160),
        url: z.string().trim().min(1).max(600).refine(isSafeHttpUrl, 'Invalid attachment URL.'),
        type: z.string().trim().min(1).max(80),
      })
    )
    .max(10),
});

app.post('/api/employee/validate-submission', requireAuth, (req: AuthedRequest, res: Response) => {
  const parsed = submissionSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid task submission.' });
    return;
  }
  res.json({ approved: true, sanitized: parsed.data });
});

const employeeProfileUpdateSchema = z
  .object({
    contactNumber: z.string().trim().max(40).optional(),
    emergencyContact: z.string().trim().max(120).optional(),
    address: z.string().trim().max(240).optional(),
    bio: z.string().trim().max(500).optional(),
    avatarUrl: safeOptionalUrl.optional(),
  })
  .strict();

app.post('/api/employee/validate-profile-update', requireAuth, (req: AuthedRequest, res: Response) => {
  const parsed = employeeProfileUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(403).json({
      error: 'You may only update permitted personal profile fields (contact number, emergency contact, address, bio, avatar URL).',
    });
    return;
  }
  res.json({ approved: true, sanitized: parsed.data });
});

// Reject unknown API routes with JSON 404
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// ------------------------------------------------------------------
// Vite Dev Middleware or Static Production Server
// ------------------------------------------------------------------
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`ZEcoda-traders server running on http://localhost:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Server startup failed:', err);
  process.exit(1);
});
