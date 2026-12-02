/**
 * VEA — Acceso de administración (usuario + contraseña).
 * POST /api/auth/adm
 *   { usuario, clave }              → crea cookie vea_adm (8 h, versión de sesión).
 *   { accion:'cambiar', email, claveActual, claveNueva }
 *                                    → cambia la contraseña propia (requiere sesión ADM);
 *                                      invalida todas las sesiones ADM previas.
 *   { accion:'restaurar', claveNueva }
 *                                    → lo restablece quien tiene sesión Google con el
 *                                      mismo correo registrado («Olvidé mi contraseña»);
 *                                      también invalida sesiones ADM previas.
 *   { accion:'enviarCodigo' }        → envía un código de 6 dígitos al correo del ADM
 *                                      (respaldo cuando no hay sesión Google; máx. 1/min).
 *   { accion:'ingresarConCodigoAdm', codigo }
 *                                    → crea sesión ADM con el código personalizado
 *                                      (permanente) o con el temporal del correo.
 *   { accion:'restaurarConCodigo', codigo, claveNueva }
 *                                    → restablece con el código recibido por correo
 *                                      (vence a los 10 min, máx. 5 intentos).
 * DELETE /api/auth/adm → cierra la sesión ADM.
 *
 * Seguridad:
 *  · Contraseña maestra VEA_ADM_PASS (Vercel) + contraseña propia (vea_config, scrypt).
 *  · Bloqueo tras 5 intentos fallidos durante 15 minutos (anti fuerza bruta).
 *  · Cookies ADM con versión de sesión: cambiar/restablecer la clave las invalida a todas.
 *  · Código por correo: hash scrypt en vea_config, nunca se guarda ni registra en claro.
 */
const crypto = require('crypto');
const { firmar, sesion, sesionAdm, nuevoSid, cookie, ipDe, userAgentDe, NOMBRE_ADM } = require('../../lib/session');
const { hashearClave, verificarClave } = require('../../lib/clave');
const { enviarCorreo } = require('../../lib/correo');
const {
  clavesSupabase, leerConfig, guardarConfig, admActivo, tokenSesion, marcarSalida,
  FALLOS_ADM, MINUTOS_BLOQUEO, minutosRestantes, textoSeguro, sesionActiva, leerEpochSesion,
  CLAVE_EPOCH_SESION, CLAVE_EPOCH_USUARIOS, epochUsuario, marcarSalidaPorEmail
} = require('../../lib/control');
const { rateLimit, rateLimitRespuesta } = require('../../lib/ratelimit');

const SUPABASE_URL = 'https://qtsfkoasfoaovadilwgk.supabase.co';
const LLAVES_CFG = [
  'adm_password_hash', 'adm_email', 'adm_ses', 'adm_fallos', 'adm_bloqueo_hasta',
  'adm_cod_hash', 'adm_cod_exp', 'adm_cod_fallos', 'adm_cod_enviado',
  'adm_cod_personal_hash',
  'acceso_cod_hash', 'acceso_cod_exp', 'acceso_cod_fallos'
];

const COD_EXPIRA_MS = 10 * 60000;   // 10 minutos de vigencia
const COD_INTENTOS = 5;             // intentos por código
const COD_REENVIO_MS = 60000;       // 1 minuto entre envíos

function iguales(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

async function registrarAcceso(fila) {
  const claves = clavesSupabase();
  if (!claves) return;
  try {
    await fetch(`${SUPABASE_URL}/rest/v1/vea_login_log`, {
      method: 'POST',
      headers: { ...claves, 'Content-Type': 'application/json', Prefer: 'return=minimal' },
      body: JSON.stringify(fila),
      cache: 'no-store'
    });
  } catch (_) {
    /* el registro del log nunca bloquea el login */
  }
}

async function cambiarClaveAdm(req, res, cuerpo) {
  if (!(await admActivo(req))) return res.status(401).json({ error: 'Requiere ingreso ADM.' });

  const email = String(cuerpo.email || '').toLowerCase().trim().slice(0, 120);
  const claveActual = String(cuerpo.claveActual || '');
  const claveNueva = String(cuerpo.claveNueva || '');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Correo inválido.' });
  }
  if (claveNueva.length < 8 || claveNueva.length > 72) {
    return res.status(400).json({ error: 'La contraseña nueva debe tener entre 8 y 72 caracteres.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  const esMaestra = Boolean(process.env.VEA_ADM_PASS) && iguales(claveActual, process.env.VEA_ADM_PASS);
  const esPropia = Boolean(cfg.adm_password_hash) && verificarClave(claveActual, cfg.adm_password_hash);
  if (!esMaestra && !esPropia) {
    return res.status(401).json({ error: 'La contraseña actual es incorrecta.' });
  }

  const guardado = await guardarConfig({
    adm_password_hash: hashearClave(claveNueva),
    adm_email: email,
    adm_ses: tokenSesion(),          // invalida todas las sesiones ADM previas (C)
    adm_fallos: '0',
    adm_bloqueo_hasta: '0'
  });
  if (!guardado) {
    return res.status(503).json({ error: 'No se pudo guardar la contraseña. Intente nuevamente.' });
  }

  await registrarAcceso({
    email: `adm:cambió su contraseña (${email})`,
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  return res.status(200).json({ ok: true, email: email });
}

async function restaurarAdmClave(req, res, cuerpo) {
  const act = await sesionActiva(req);
  const s = act.ok ? act.datos : null;
  if (!s || s.proveedor !== 'google' || !s.email) {
    return res.status(401).json({
      error: 'Verifíquese con Google primero: ingrese al módulo con su cuenta de Google y vuelva a esta pantalla.'
    });
  }

  const claveNueva = String(cuerpo.claveNueva || '');
  if (claveNueva.length < 8 || claveNueva.length > 72) {
    return res.status(400).json({ error: 'La contraseña nueva debe tener entre 8 y 72 caracteres.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  if (!cfg.adm_email) {
    return res.status(400).json({
      error: 'Aún no registró su correo de administrador. Ingrese con la contraseña maestra y en «Mi contraseña» defina su clave y correo.'
    });
  }
  if (String(s.email).toLowerCase() !== String(cfg.adm_email).toLowerCase()) {
    return res.status(403).json({
      error: `Su sesión actual (${s.email}) no corresponde a la cuenta Google del administrador. Inicie sesión con la cuenta registrada.`
    });
  }

  const guardado = await guardarConfig({
    adm_password_hash: hashearClave(claveNueva),
    adm_ses: tokenSesion(),          // invalida sesiones ADM previas (C)
    adm_fallos: '0',
    adm_bloqueo_hasta: '0'
  });
  if (!guardado) {
    return res.status(503).json({ error: 'No se pudo guardar la contraseña. Intente nuevamente.' });
  }

  await registrarAcceso({
    email: `adm:restableció su contraseña (${String(s.email).toLowerCase()})`,
    nombre: String(s.nombre || 'Administrador'),
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  return res.status(200).json({ ok: true });
}

async function enviarCodigoAdm(req, res) {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    return res.status(503).json({ error: 'El servicio de correo aún no está configurado en el servidor.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  if (!cfg.adm_email) {
    return res.status(400).json({
      error: 'Aún no registró su correo de administrador. Ingrese con la contraseña maestra y en «Mi contraseña» defina su clave y correo.'
    });
  }
  const enviado = Number(cfg.adm_cod_enviado) || 0;
  if (Date.now() - enviado < COD_REENVIO_MS) {
    return res.status(429).json({ error: 'Espere un minuto antes de solicitar otro código.' });
  }

  const codigo = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const guardado = await guardarConfig({
    adm_cod_hash: hashearClave(codigo),
    adm_cod_exp: String(Date.now() + COD_EXPIRA_MS),
    adm_cod_fallos: '0',
    adm_cod_enviado: String(Date.now())
  });
  if (!guardado) return res.status(503).json({ error: 'No se pudo generar el código. Intente nuevamente.' });

  const html =
    '<div style="font-family:Arial,Helvetica,sans-serif;background:#0f172a;padding:28px;color:#e2e8f0;border-radius:14px">' +
    '<p style="font-size:12px;letter-spacing:2px;color:#f59e0b;font-weight:800;margin:0 0 12px">MÓDULO VEA — RECUPERACIÓN DE CONTRASEÑA</p>' +
    '<p style="font-size:14px;margin:0 0 16px">Use el siguiente código para restablecer la contraseña de administrador. Vence en <b>10 minutos</b>.</p>' +
    '<p style="font-size:40px;font-weight:800;letter-spacing:12px;color:#fbbf24;margin:0;text-align:center;background:#1e293b;border-radius:10px;padding:16px">' + codigo + '</p>' +
    '<p style="font-size:12px;color:#94a3b8;margin:16px 0 0">Si usted no solicitó este código, ignore este correo: no cambió nada.</p>' +
    '</div>';

  const r = await enviarCorreo({ para: cfg.adm_email, asunto: 'Codigo de recuperacion - Modulo VEA', html: html });
  if (r.error) {
    if (r.error === 'credenciales') {
      console.error('correo: credenciales GMAIL_USER/GMAIL_APP_PASSWORD rechazadas (SMTP 535)');
      return res.status(502).json({ error: 'El servidor de correo rechazó las credenciales. Revise GMAIL_USER y GMAIL_APP_PASSWORD en Vercel.' });
    }
    console.error('correo: fallo enviando código →', r.error, r.detalle || '');
    return res.status(502).json({ error: 'No se pudo enviar el correo. Intente de nuevo en un minuto.' });
  }

  await registrarAcceso({
    email: 'adm:solicitó código por correo',
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  return res.status(200).json({
    ok: true,
    mensaje: 'Código enviado al correo del administrador. Vence en 10 minutos; puede tardar hasta 3 minutos en llegar.'
  });
}

async function restaurarConCodigoAdm(req, res, cuerpo) {
  const codigo = String(cuerpo.codigo || '').trim();
  const claveNueva = String(cuerpo.claveNueva || '');
  if (!/^\d{6}$/.test(codigo)) {
    return res.status(400).json({ error: 'Escriba el código de 6 dígitos recibido por correo.' });
  }
  if (claveNueva.length < 8 || claveNueva.length > 72) {
    return res.status(400).json({ error: 'La contraseña nueva debe tener entre 8 y 72 caracteres.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  if (!cfg.adm_cod_hash || !(Number(cfg.adm_cod_exp) > Date.now())) {
    return res.status(400).json({ error: 'El código no existe o ya expiró. Solicite uno nuevo.' });
  }
  const fallos = Number(cfg.adm_cod_fallos) || 0;
  if (fallos >= COD_INTENTOS) {
    await guardarConfig({ adm_cod_hash: '', adm_cod_exp: '0', adm_cod_fallos: '0' });
    return res.status(429).json({ error: 'Código bloqueado por intentos fallidos. Solicite uno nuevo.' });
  }

  if (!verificarClave(codigo, cfg.adm_cod_hash)) {
    const nuevos = fallos + 1;
    if (nuevos >= COD_INTENTOS) {
      await guardarConfig({ adm_cod_hash: '', adm_cod_exp: '0', adm_cod_fallos: '0' });
      await registrarAcceso({
        email: 'adm:código incorrecto (bloqueado)',
        nombre: 'Intento de acceso ADM',
        proveedor: 'adm',
        ip: ipDe(req),
        user_agent: userAgentDe(req),
        exito: false
      });
      return res.status(429).json({ error: 'Código bloqueado por intentos fallidos. Solicite uno nuevo.' });
    }
    await guardarConfig({ adm_cod_fallos: String(nuevos) });
    return res.status(401).json({ error: `Código incorrecto. Quedan ${COD_INTENTOS - nuevos} intento(s).` });
  }

  const guardado = await guardarConfig({
    adm_password_hash: hashearClave(claveNueva),
    adm_ses: tokenSesion(),          // invalida sesiones ADM previas (C)
    adm_fallos: '0',
    adm_bloqueo_hasta: '0',
    adm_cod_hash: '',
    adm_cod_exp: '0',
    adm_cod_fallos: '0',
    adm_cod_enviado: '0'
  });
  if (!guardado) {
    return res.status(503).json({ error: 'No se pudo guardar la contraseña. Intente nuevamente.' });
  }

  await registrarAcceso({
    email: 'adm:restableció su contraseña con código por correo',
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  return res.status(200).json({ ok: true });
}

/**
 * «Desconectar a todos»: sube el epoch de sesión (sesion_global_v) en
 * public.vea_config. Toda cookie de usuario firmada antes deja de valer al
 * instante (Google y registro). La sesión del propio ADM se re-emite con el
 * epoch nuevo para que NO se caiga al pulsar el botón.
 * Requiere sesión ADM activa (no sirven las credenciales del login).
 */
async function desconectarTodosAdm(req, res) {
  const adm = await admActivo(req);
  if (!adm) return res.status(401).json({ error: 'Requiere sesión de administrador.' });

  const lectura = await leerConfig([CLAVE_EPOCH_SESION]);
  if (!lectura || lectura.error || !lectura.cfg) {
    return res.status(502).json({ error: 'No se pudo leer la configuración. Intente nuevamente.' });
  }
  const actual = Number.parseInt(String(lectura.cfg[CLAVE_EPOCH_SESION] || '0').trim(), 10);
  const nuevo = (Number.isFinite(actual) && actual >= 0 ? actual : 0) + 1;

  if (!(await guardarConfig({ [CLAVE_EPOCH_SESION]: String(nuevo) }))) {
    return res.status(500).json({ error: 'No se pudo desconectar a los usuarios. Intente nuevamente.' });
  }

  await registrarAcceso({
    email: String(adm.email || 'adm:desconocido'),
    nombre: 'Desconectó a todos los usuarios conectados',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  // Re-emite la cookie del ADM con el epoch nuevo (no debe caerse él mismo).
  const token = firmar({
    email: adm.email,
    nombre: adm.nombre || 'Administrador',
    proveedor: 'adm',
    v: adm.v || '',
    sid: adm.sid,
    gv: nuevo
  }, 8);
  res.setHeader('Set-Cookie', cookie(NOMBRE_ADM, token, 8));
  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({ ok: true, epoch: nuevo });
}

/**
 * «Desconectar a este usuario»: sube el epoch del correo en
 * public.vea_config (`sesion_usuarios_v`) y cierra su presencia. La cookie del
 * usuario deja de valer al instante aunque esté usando el módulo ahora mismo
 * (Google o registro por igual) y tendrá que volver a ingresar. La sesión del
 * ADM no se afecta.
 */
async function desconectarUsuarioAdm(req, res, cuerpo) {
  const adm = await admActivo(req);
  if (!adm) return res.status(401).json({ error: 'Requiere sesión de administrador.' });

  const email = String(cuerpo.email || '').trim().toLowerCase().slice(0, 200);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Correo no válido.' });
  }

  const lectura = await leerConfig([CLAVE_EPOCH_USUARIOS]);
  if (!lectura || lectura.error || !lectura.cfg) {
    return res.status(502).json({ error: 'No se pudo leer la configuración. Intente nuevamente.' });
  }
  let mapa = {};
  try {
    const crudo = lectura.cfg[CLAVE_EPOCH_USUARIOS];
    const parseado = crudo ? JSON.parse(crudo) : {};
    if (parseado && typeof parseado === 'object' && !Array.isArray(parseado)) mapa = parseado;
  } catch (_) {
    mapa = {};
  }
  const nuevo = epochUsuario(mapa, email) + 1;
  mapa[email] = nuevo;

  if (!(await guardarConfig({ [CLAVE_EPOCH_USUARIOS]: JSON.stringify(mapa) }))) {
    return res.status(500).json({ error: 'No se pudo desconectar a ese usuario. Intente nuevamente.' });
  }

  // Cierra su presencia para que «Quién está conectado» lo refleje enseguida.
  try { await marcarSalidaPorEmail(email); } catch (_) {}

  await registrarAcceso({
    email: String(adm.email || 'adm:desconocido'),
    nombre: 'Desconectó a ' + email,
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({ ok: true, email: email, epoch: nuevo });
}

async function crearSesionAdmPorCodigo(req, res, cfg) {
  const sid = nuevoSid();
  await registrarAcceso({
    email: `adm:${usuarioEsperadoFijo(req)}`,
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true,
    sesion_id: sid
  });

  const epochAdm = await leerEpochSesion();
  const token = firmar({
    email: `adm:${usuarioEsperadoFijo(req)}`,
    nombre: 'Administrador',
    proveedor: 'adm',
    v: cfg.adm_ses || '',
    sid: sid,
    gv: epochAdm === null ? 0 : epochAdm
  }, 8);
  res.setHeader('Set-Cookie', cookie(NOMBRE_ADM, token, 8));
  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({ ok: true });
}

/**
 * Ingreso de administrador con código.
 *  1) Código personalizado: permanente, no vence y no se consume.
 *  2) Código temporal enviado al correo: 10 min, 5 intentos, un solo uso.
 */
async function ingresarConCodigoAdm(req, res, cuerpo) {
  const codigo = String(cuerpo && cuerpo.codigo ? cuerpo.codigo : '').trim();
  if (!/^\d{6}$/.test(codigo)) {
    return res.status(400).json({ error: 'Escriba el código de 6 dígitos.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  /* El código personalizado es eterno: se valida primero y nunca se borra. */
  if (cfg.adm_cod_personal_hash && verificarClave(codigo, cfg.adm_cod_personal_hash)) {
    return crearSesionAdmPorCodigo(req, res, cfg);
  }

  const temporalActivo = Boolean(cfg.adm_cod_hash && Number(cfg.adm_cod_exp) > Date.now());
  if (!temporalActivo) {
    return res.status(400).json({ error: 'Código incorrecto. Verifique los 6 dígitos o solicite uno nuevo.' });
  }
  const fallos = Number(cfg.adm_cod_fallos) || 0;
  if (fallos >= COD_INTENTOS) {
    await guardarConfig({ adm_cod_hash: '', adm_cod_exp: '0', adm_cod_fallos: '0' });
    return res.status(429).json({ error: 'Código temporal bloqueado. Solicite uno nuevo.' });
  }
  if (!verificarClave(codigo, cfg.adm_cod_hash)) {
    const nuevos = fallos + 1;
    await guardarConfig({ adm_cod_fallos: String(nuevos) });
    return res.status(401).json({
      error: nuevos >= COD_INTENTOS
        ? 'Código temporal bloqueado. Solicite uno nuevo.'
        : `Código incorrecto. Quedan ${COD_INTENTOS - nuevos} intento(s).`
    });
  }

  await guardarConfig({
    adm_cod_hash: '', adm_cod_exp: '0', adm_cod_fallos: '0', adm_cod_enviado: '0',
    adm_fallos: '0', adm_bloqueo_hasta: '0'
  });
  return crearSesionAdmPorCodigo(req, res, cfg);
}

function usuarioEsperadoFijo() {
  return process.env.VEA_ADM_USER || 'adm';
}

const COD_ACCESO_INTENTOS = 5;

/**
 * Código de acceso al login generado por el administrador.
 * El ADM lo genera con sesión ADM y se lo entrega al usuario; el usuario lo
 * valida desde el login para que aparezca «Continuar con Google».
 */
async function generarCodigoAcceso(req, res, cuerpo) {
  if (!(await admActivo(req))) return res.status(401).json({ error: 'Requiere ingreso ADM.' });

  /* El administrador puede escribir su propio código o dejar que se genere uno. */
  const propio = String(cuerpo && cuerpo.codigo ? cuerpo.codigo : '').trim();
  const personalizado = /^\d{6}$/.test(propio);
  if (propio && !personalizado) {
    return res.status(400).json({ error: 'El código personalizado debe tener exactamente 6 dígitos.' });
  }
  const codigo = personalizado ? propio : String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const hash = hashearClave(codigo);
  const expira = personalizado ? 0 : Date.now() + COD_EXPIRA_MS;
  const datos = personalizado
    ? {
        adm_cod_personal_hash: hash,   // permanente: nunca vence ni se consume
        acceso_cod_hash: hash,
        acceso_cod_exp: '0',
        acceso_cod_fallos: '0'
      }
    : {
        acceso_cod_hash: hash,
        acceso_cod_exp: String(expira),
        acceso_cod_fallos: '0'
      };
  const guardado = await guardarConfig(datos);
  if (!guardado) return res.status(503).json({ error: 'No se pudo guardar el código. Intente nuevamente.' });

  await registrarAcceso({
    email: 'adm:generó código de acceso al login',
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true
  });

  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({
    ok: true, codigo: codigo, personalizado: personalizado,
    permanente: personalizado, expira: expira
  });
}

async function validarCodigoAcceso(req, res, cuerpo) {
  if (!rateLimit('cod-acceso:' + ipDe(req), 10)) return rateLimitRespuesta(res);

  const codigo = String(cuerpo.codigo || '').trim();
  if (!/^\d{6}$/.test(codigo)) {
    return res.status(400).json({ error: 'Escriba el código de 6 dígitos.' });
  }

  const lectura = await leerConfig(LLAVES_CFG);
  if (lectura.error) return res.status(503).json({ error: lectura.error });
  const cfg = lectura.cfg;

  /* El código personalizado es permanente y tampoco se consume aquí. */
  if (cfg.adm_cod_personal_hash && verificarClave(codigo, cfg.adm_cod_personal_hash)) {
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ ok: true, permanente: true });
  }

  if (!cfg.acceso_cod_hash || !(Number(cfg.acceso_cod_exp) > Date.now())) {
    return res.status(400).json({ error: 'El código no existe o ya expiró. Solicite uno nuevo al administrador.' });
  }

  const fallos = Number(cfg.acceso_cod_fallos) || 0;
  if (fallos >= COD_ACCESO_INTENTOS) {
    await guardarConfig({ acceso_cod_hash: '', acceso_cod_exp: '0', acceso_cod_fallos: '0' });
    return res.status(429).json({ error: 'Código bloqueado por intentos fallidos. Solicite uno nuevo.' });
  }

  if (!verificarClave(codigo, cfg.acceso_cod_hash)) {
    await guardarConfig({ acceso_cod_fallos: String(fallos + 1) });
    return res.status(401).json({
      error: 'Código incorrecto. Quedan ' + (COD_ACCESO_INTENTOS - fallos - 1) + ' intento(s).'
    });
  }

  /* Un solo uso: al validar se inhabilita. */
  await guardarConfig({ acceso_cod_hash: '', acceso_cod_exp: '0', acceso_cod_fallos: '0' });
  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({ ok: true });
}

module.exports = async function handler(req, res) {
  if (req.method === 'DELETE') {
    const sa = sesionAdm(req);
    if (sa && sa.sid) await marcarSalida(sa.sid);
    res.setHeader('Set-Cookie', cookie(NOMBRE_ADM, '', 0));
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ ok: true });
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST, DELETE');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const usuarioEsperado = process.env.VEA_ADM_USER;
  const claveEsperada = process.env.VEA_ADM_PASS;
  if (!usuarioEsperado || !claveEsperada || !process.env.VEA_AUTH_SECRET) {
    return res.status(503).json({
      error: 'Administración no configurada',
      detalle: 'Faltan VEA_ADM_USER, VEA_ADM_PASS o VEA_AUTH_SECRET en las variables de Vercel.'
    });
  }

  let cuerpo = {};
  try {
    cuerpo = typeof req.body === 'object' && req.body !== null ? req.body : JSON.parse(req.body || '{}');
  } catch (_) {
    return res.status(400).json({ error: 'Cuerpo inválido' });
  }

  const accion = String(cuerpo.accion || '');
  if (accion === 'desconectarTodos') return desconectarTodosAdm(req, res);
  if (accion === 'desconectarUsuario') return desconectarUsuarioAdm(req, res, cuerpo);
  if (accion === 'cambiar') return cambiarClaveAdm(req, res, cuerpo);
  if (accion === 'restaurar') return restaurarAdmClave(req, res, cuerpo);
  if (accion === 'enviarCodigo') return enviarCodigoAdm(req, res);
  if (accion === 'restaurarConCodigo') return restaurarConCodigoAdm(req, res, cuerpo);
  if (accion === 'generarCodigoAcceso') return generarCodigoAcceso(req, res, cuerpo);
  if (accion === 'validarCodigoAcceso') return validarCodigoAcceso(req, res, cuerpo);

  // Rate limiting por IP en login ADM: máx. 15 intentos cada 15 minutos
  if (!rateLimit(ipDe(req), 15)) return rateLimitRespuesta(res);

  if (accion === 'ingresarConCodigoAdm') return ingresarConCodigoAdm(req, res, cuerpo);

  const usuario = String(cuerpo.usuario || '');
  const clave = String(cuerpo.clave || '');

  // Config para: bloqueo de intentos, contraseña propia y versión de sesión.
  const lecturaCfg = await leerConfig(LLAVES_CFG);
  const cfg = lecturaCfg.cfg || {};   // sin config legible: degradar (solo maestra)

  const ahora = Date.now();
  const hasta = Number(cfg.adm_bloqueo_hasta || 0);
  if (hasta > ahora) {
    return res.status(429).json({
      error: `Demasiados intentos fallidos. Su cuenta está bloqueada durante ${minutosRestantes(hasta)} minuto(s).`
    });
  }

  let valido = usuario.length > 0 && clave.length > 0 &&
    iguales(usuario, usuarioEsperado) && iguales(clave, claveEsperada);

  if (!valido && usuario.length > 0 && clave.length > 0 &&
      iguales(usuario, usuarioEsperado) && cfg.adm_password_hash) {
    valido = verificarClave(clave, cfg.adm_password_hash);
  }

  if (!valido) {
    const fallos = (Number(cfg.adm_fallos) || 0) + 1;
    const pares = { adm_fallos: String(fallos) };
    if (fallos >= FALLOS_ADM) {
      pares.adm_fallos = '0';
      pares.adm_bloqueo_hasta = String(ahora + MINUTOS_BLOQUEO * 60000);
    }
    await guardarConfig(pares);
    await registrarAcceso({
      email: `adm:${textoSeguro(usuario, 60) || '(vacío)'}`,
      nombre: 'Intento de acceso ADM',
      proveedor: 'adm',
      ip: ipDe(req),
      user_agent: userAgentDe(req),
      exito: false
    });
    if (fallos >= FALLOS_ADM) {
      return res.status(429).json({
        error: `Demasiados intentos fallidos. Su cuenta está bloqueada durante ${MINUTOS_BLOQUEO} minutos.`
      });
    }
    return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
  }

  if ((Number(cfg.adm_fallos) || 0) > 0 || hasta > 0) {
    await guardarConfig({ adm_fallos: '0', adm_bloqueo_hasta: '0' });
  }

  const sid = nuevoSid();
  await registrarAcceso({
    email: `adm:${usuarioEsperado}`,
    nombre: 'Administrador',
    proveedor: 'adm',
    ip: ipDe(req),
    user_agent: userAgentDe(req),
    exito: true,
    sesion_id: sid
  });

  const epochAdm = await leerEpochSesion();
  const token = firmar({
    email: `adm:${usuarioEsperado}`,
    nombre: 'Administrador',
    proveedor: 'adm',
    v: cfg.adm_ses || '',            // versión de sesión (C)
    sid: sid,                        // id de sesión (permanencia en el log)
    gv: epochAdm === null ? 0 : epochAdm  // kill-switch global
  }, 8);
  res.setHeader('Set-Cookie', cookie(NOMBRE_ADM, token, 8));
  res.setHeader('Cache-Control', 'no-store');
  return res.status(200).json({ ok: true });
};
