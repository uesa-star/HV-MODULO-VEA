/**
 * VEA — Servidor del módulo (protegido).
 * GET / → exige cookie de sesión Google y devuelve el HTML del módulo.
 * Sin sesión → 302 a /login.html. El HTML vive en modulo-vea/ (raíz del
 * proyecto). Antes vivía en node_modules/modulo-vea/, pero Vercel NO sube
 * node_modules al servidor de build: la función terminaba leyendo una copia
 * vieja de la caché de build y los cambios nunca llegaban a producción.
 * El acceso público a /modulo-vea/** se bloquea en vercel.json.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { sesionActiva, esAdminSesion, leerPermisosModulos, admActivo } = require('../lib/control');

// Orden de búsqueda: ruta nueva (siempre se despliega) y respaldo legado.
const BASES_MODULO = [
  path.join(process.cwd(), 'modulo-vea'),
  path.join(process.cwd(), 'node_modules', 'modulo-vea')
];

let htmlCache = null;
let semillaCache = null;
let buildCache = null;

function leerRecursoModulo(nombre) {
  let ultimoError = null;
  for (const base of BASES_MODULO) {
    try {
      return fs.readFileSync(path.join(base, nombre), 'utf8');
    } catch (err) {
      ultimoError = err;
    }
  }
  throw ultimoError || new Error('Recurso del módulo no encontrado: ' + nombre);
}

function cargarHtml() {
  if (htmlCache) return htmlCache;
  htmlCache = leerRecursoModulo('index.html');
  return htmlCache;
}

function huellaBuild(html) {
  if (!buildCache) buildCache = crypto.createHash('md5').update(html, 'utf8').digest('hex').slice(0, 10);
  return buildCache;
}

function conMarcaBuild(html) {
  if (html.indexOf('name="vea-build"') >= 0) return html;
  return html.replace('</head>', '<meta name="vea-build" content="' + huellaBuild(html) + '">\n</head>');
}

/**
 * Semilla IASS (1.344 casos agregados). Antes viajaba incrustada en el HTML
 * (~318 KB en cada carga). Ahora se sirve aparte en /api/app?recurso=semilla-iass
 * con la misma revalidación de sesión y permiso del módulo.
 */
function cargarSemillaIass() {
  if (semillaCache) return semillaCache;
  semillaCache = leerRecursoModulo('vea-seed-iass.json');
  return semillaCache;
}

/**
 * Huella del HTML activo. Se expone en la cabecera X-Vea-Build incluso en la
 * redirección a /login.html, así se puede verificar desde fuera qué versión
 * está sirviendo producción sin necesidad de autenticarse.
 */
function marcaBuildSegura() {
  try { return huellaBuild(cargarHtml()); }
  catch (_) { return 'sin-html'; }
}

const SEMILLA_VACIA = '{"registros":[]}';

/**
 * IASS viaja como semilla incrustada en el HTML (no por /api/vea-data), así que
 * sin este paso llegaría a cualquiera con sesión. Si el usuario no tiene el
 * módulo iass se entrega la semilla vacía.
 */
function sinSemillaIass(html) {
  return html.replace(
    /(<script type="application\/json" id="vea-seed-iass">)[\s\S]*?(<\/script>)/,
    '$1{"registros":[]}$2'
  );
}

module.exports = async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.setHeader('Allow', 'GET, HEAD');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const esAdm = await admActivo(req);
  const sesionOk = await sesionActiva(req);
  if (!sesionOk.ok && !esAdm) {
    res.setHeader('Location', '/login.html');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Vea-Build', marcaBuildSegura());
    return res.status(302).end();
  }

  try {
    const admin = esAdm || (sesionOk.ok ? await esAdminSesion(req, sesionOk.datos) : false);
    let modulos = [];
    if (!admin && sesionOk.ok) {
      const mapa = await leerPermisosModulos();
      const correo = String((sesionOk.datos && sesionOk.datos.email) || '').trim().toLowerCase();
      modulos = (mapa && mapa[correo]) || [];
    }

    if (String((req.query && req.query.recurso) || '') === 'semilla-iass') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'private, max-age=300');
      res.setHeader('X-Robots-Tag', 'noindex, nofollow');
      if (!admin && modulos.indexOf('iass') < 0) return res.status(200).send(SEMILLA_VACIA);
      try { return res.status(200).send(cargarSemillaIass()); }
      catch (_) { return res.status(200).send(SEMILLA_VACIA); }
    }

    let html = cargarHtml();
    if (!admin && modulos.indexOf('iass') < 0) html = sinSemillaIass(html);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'private, no-store, max-age=0');
    res.setHeader('X-Vea-Build', huellaBuild(cargarHtml()));
    html = conMarcaBuild(html);
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    return res.status(200).send(html);
  } catch (err) {
    console.error('[VEA app]', err);
    res.setHeader('X-Vea-Build', marcaBuildSegura());
    return res.status(500).json({ error: 'Módulo no disponible' });
  }
};
