/**
 * VEA — Arbovirosis derivado de la tabla `individual`.
 *
 * La base de Vigilancia no tiene una tabla `arbovirosis`; los casos de
 * dengue, malaria, chikungunya, zika y leishmaniasis llegan dentro de
 * `individual` (notificación individual) con los códigos CIE-10 en la
 * columna `diagnostic` y la clasificación en `tipo_dx`.
 *
 * Este módulo lee `individual` con la llave de servidor, filtra SOLO los
 * eventos de arbovirosis y devuelve una fila por caso con campos no
 * identificables (sin nombres, DNI, dirección ni historia clínica).
 */

const SUPABASE_URL = 'https://qtsfkoasfoaovadilwgk.supabase.co';
const CAMPOS = 'ano,semana,diagnostic,enfermedad,tipo_dx,edad,tipo_edad,sexo,muestra,fecha_hos,fecha_def,fecha_ini,fecha_not';
const LOTE = 1000;
const TTL_MS = 60 * 1000;

let cache = { clave: '', ts: 0, filas: [] };
let enVuelo = { clave: '', promesa: null };

function texto(valor) {
  return String(valor === undefined || valor === null ? '' : valor).trim();
}

function tieneFecha(valor) {
  const t = texto(valor);
  return t !== '' && t !== '0000-00-00' && !/^null$/i.test(t);
}

function edadEnAnios(valor, tipo) {  const n = Number.parseFloat(texto(valor).replace(',', '.'));
  if (!Number.isFinite(n)) return null;
  const t = texto(tipo).toUpperCase();
  if (t === 'M') return Math.round((n / 12) * 100) / 100;
  if (t === 'D') return Math.round((n / 365) * 100) / 100;
  return n;
}

function clasificar(tipoDx) {
  const t = texto(tipoDx).toUpperCase();
  if (t === 'CONFIRMADO' || t === 'C') return 'Confirmado';
  if (t === 'PROBABLE' || t === 'P') return 'Probable';
  if (t === 'DESCARTADO' || t === 'D') return 'Descartado';
  return '';
}

function muestra(valor) {
  const t = texto(valor).toUpperCase();
  if (t === 'S') return 'Muestra tomada';
  if (t === 'N') return 'Sin muestra';
  if (t === 'I') return 'Muestra insuficiente';
  return 'No registra';
}

function enfermedad(codigo, nombre) {
  const c = texto(codigo).toUpperCase();
  const n = texto(nombre).toUpperCase();
  if (/^B55/.test(c) || n.includes('LEISHMANIA')) return 'Leishmaniasis';
  if (/^B5[0-4]/.test(c) || n.includes('PALUDISMO') || n.includes('MALARIA')) return 'Malaria';
  if (c === 'A92.0' || n.includes('CHIKUNGUNYA')) return 'Chikungunya';
  if (c === 'A92.8' || n.includes('ZIKA')) return 'Zika';
  if (/^(A90|A91|A97)/.test(c) || n.includes('DENGUE')) return 'Dengue';
  return null;
}

/** Convierte filas crudas de `individual` en casos de arbovirosis. */
function mapearFilas(filas) {
  const salida = [];
  for (const r of Array.isArray(filas) ? filas : []) {
    const anio = texto(r && r.ano);
    const se = Number.parseInt(texto(r && r.semana), 10);
    if (!/^\d{4}$/.test(anio) || !Number.isFinite(se) || se < 1 || se > 53) continue;
    const enf = enfermedad(r.diagnostic, r.enfermedad);
    if (!enf) continue;
    const clasificacion = clasificar(r.tipo_dx);
    const resultado = clasificacion === 'Confirmado'
      ? 'Positivo'
      : clasificacion === 'Descartado'
        ? 'Negativo'
        : 'Pendiente';
    const condicion = tieneFecha(r.fecha_def)
      ? 'Fallecido'
      : tieneFecha(r.fecha_hos)
        ? 'Hospitalizado'
        : 'Ambulatorio';
    // Mes real desde fecha de inicio de síntomas o notificación (si hay).
    // Si no hay fecha, se aproxima por semana epidemiológica (como antes).
    let mes = 0;
    const fMes = texto(r.fecha_ini) || texto(r.fecha_not);
    if (fMes) {
      const d = new Date(fMes + 'T00:00:00');
      if (!isNaN(d.getTime())) mes = d.getMonth() + 1;
    }
    if (!mes) mes = Math.min(12, Math.max(1, Math.ceil(se / 4.345)));
    salida.push({
      ano: anio,
      semana: se,
      mes,
      enfermedad: enf,
      diagnostico: texto(r.diagnostic).toUpperCase(),
      tipo_prueba: muestra(r.muestra),
      resultado,
      clasificacion: clasificacion || 'Notificado',
      condicion,
      edad: edadEnAnios(r.edad, r.tipo_edad),
      sexo: texto(r.sexo).toUpperCase() || null,
      total: 1
    });
  }
  return salida;
}

async function descargarIndividual(key, year) {
  const filas = [];
  let offset = 0;
  let ordenar = true;
  for (let pagina = 0; pagina < 40; pagina++) {
    const params = new URLSearchParams({
      select: CAMPOS,
      limit: String(LOTE),
      offset: String(offset)
    });
    if (ordenar) params.set('order', '_row_id.asc');
    if (year) params.set('ano', `eq.${year}`);
    const respuesta = await fetch(`${SUPABASE_URL}/rest/v1/individual?${params.toString()}`, {
      headers: { apikey: key, Authorization: `Bearer ${key}`, Accept: 'application/json' },
      cache: 'no-store'
    });
    if (!respuesta.ok) {
      // `_row_id` puede no existir en algunas copias: se reintenta sin orden.
      if (ordenar && pagina === 0) {
        ordenar = false;
        continue;
      }
      throw new Error(`individual HTTP ${respuesta.status}`);
    }
    const datos = await respuesta.json();
    if (!Array.isArray(datos) || !datos.length) break;
    filas.push(...datos);
    if (datos.length < LOTE) break;
    offset += LOTE;
  }
  return filas;
}

async function filasArbovirosis(key, year) {
  const clave = year || 'todos';
  const ahora = Date.now();
  if (cache.clave === clave && cache.filas.length && (ahora - cache.ts) < TTL_MS) {
    return cache.filas;
  }
  // Varias páginas del cliente llegan a la vez: comparten una sola descarga.
  if (enVuelo.clave === clave && enVuelo.promesa) return enVuelo.promesa;
  const promesa = (async () => {
    const crudas = await descargarIndividual(key, year);
    const mapeadas = mapearFilas(crudas);
    cache = { clave, ts: Date.now(), filas: mapeadas };
    return mapeadas;
  })();
  enVuelo = { clave, promesa };
  try {
    return await promesa;
  } finally {
    if (enVuelo.promesa === promesa) enVuelo = { clave: '', promesa: null };
  }
}

/** Devuelve la página pedida por el cliente (offset/limit) ya mapeada. */
async function obtenerArbovirosis(key, year, offset, limit) {
  const filas = await filasArbovirosis(key, year);
  const desde = Number.isFinite(offset) && offset > 0 ? offset : 0;
  const hasta = desde + (Number.isFinite(limit) && limit > 0 ? limit : 300);
  return filas.slice(desde, hasta);
}

module.exports = {
  mapearFilas,
  obtenerArbovirosis,
  _internos: { enfermedad, clasificar, muestra, edadEnAnios }
};
