// Requisitos: Node 18+ (usa fetch nativo)
// Variáveis de ambiente obrigatórias/sugeridas:
// PORT=3000
// VERIFY_TOKEN=<WEBHOOK_VERIFY_TOKEN>
// WEBHOOK_FORWARD_URL=https://exemplo.com/seu-endpoint
// APP_SECRET=<APP_SECRET_DA_SUA_APP> (opcional, para validar assinatura)

const express = require('express');
const crypto = require('crypto');

const app = express();

// --- (Opcional) Guardar o raw body para validar a assinatura ---
function rawBodySaver(req, res, buf) {
  // Só armazena se houver APP_SECRET configurado
  if (process.env.APP_SECRET) {
    req.rawBody = buf;
  }
}

// Parse JSON com verificador para capturar raw body
app.use(express.json({ verify: rawBodySaver }));

const port = process.env.PORT || 3000;
const verifyToken = process.env.VERIFY_TOKEN;
const forwardUrl = process.env.WEBHOOK_FORWARD_URL;

// --- (Opcional) Validação da assinatura X-Hub-Signature-256 ---
function verifyMetaSignature(req) {
  const appSecret = process.env.APP_SECRET;
  if (!appSecret) return true; // se não configurar, não valida

  const signatureHeader = req.get('x-hub-signature-256');
  if (!signatureHeader || !req.rawBody) return false;

  const expected =
    'sha256=' + crypto.createHmac('sha256', appSecret).update(req.rawBody).digest('hex');

  try {
    // timing-safe compare
    return crypto.timingSafeEqual(Buffer.from(signatureHeader), Buffer.from(expected));
  } catch {
    return false;
  }
}

// GET: Verificação do webhook (challenge)
app.get('/', (req, res) => {
  const { 'hub.mode': mode, 'hub.challenge': challenge, 'hub.verify_token': token } = req.query;

  if (mode === 'subscribe' && token === verifyToken) {
    console.log('WEBHOOK VERIFIED');
    res.status(200).send(challenge);
  } else {
    res.status(403).end();
  }
});

// POST: Recebimento dos eventos
app.post('/', (req, res) => {
  // (Opcional) Bloqueia se a assinatura for inválida
  if (!verifyMetaSignature(req)) {
    console.error('Assinatura X-Hub-Signature-256 inválida.');
    return res.status(401).send('Invalid signature');
  }

  const timestamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  console.log(`\n\nWebhook received ${timestamp}\n`);
  console.log(JSON.stringify(req.body, null, 2));

  // Responde rápido para a Meta
  res.status(200).send('EVENT_RECEIVED');

  // Encaminha em background (não bloqueia a resposta acima)
  if (!forwardUrl) {
    console.warn('WEBHOOK_FORWARD_URL não configurada. Pulando forward.');
    return;
  }

  // Repassa o payload e alguns headers úteis
  (async () => {
    const controller = new AbortController();
    const timeoutMs = Number(process.env.FORWARD_TIMEOUT_MS || 3000);
    const t = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const resp = await fetch(forwardUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          // Repasse a assinatura e UA originais — útil para validações downstream
          'X-Hub-Signature-256': req.get('x-hub-signature-256') || '',
          'User-Agent': req.get('user-agent') || '',
          // Metadados opcionais
          'X-Forwarded-By': 'meta-webhook-forwarder',
          'X-Source-IP': req.ip || '',
        },
        body: JSON.stringify(req.body),
        signal: controller.signal,
      });

      clearTimeout(t);

      if (!resp.ok) {
        const text = await resp.text().catch(() => '');
        console.error(`Forward falhou: ${resp.status} ${resp.statusText} ${text}`);
      } else {
        console.log(`Forward OK -> ${forwardUrl}`);
      }
    } catch (err) {
      clearTimeout(t);
      console.error(`Erro ao encaminhar webhook:`, err.message || err);
    }
  })();
});

// Subir servidor
app.listen(port, () => {
  console.log(`\nListening on port ${port}\n`);
});
