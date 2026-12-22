#!/usr/bin/env python3
"""Descarga el Excel VEA privado de Drive y reemplaza sus tablas en Supabase.

Las credenciales se leen exclusivamente desde variables de entorno de GitHub Actions.

Regla operativa:
- Obligatorias: EDAS, IRAS, FEBRILES, INDIVIDUAL, SOAT.
- Opcionales: VIH, TBC, INVI, DIABETES. Si no existen en el Master, no bloquean la carga ni se altera
  el contenido existente de esas tablas en Supabase.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unicodedata
from datetime import date, datetime, time, timedelta
from typing import Any

import requests
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload
from openpyxl import load_workbook

REQUIRED_SHEETS = {
    "EDAS": "edas",
    "IRAS": "iras",
    "FEBRILES": "febriles",
    "INDIVIDUAL": "individual",
    "SOAT": "soat",
}

OPTIONAL_SHEETS = {
    "VIH": "vih",
    "TBC": "tbc",
    "INVI": "invi",
    "DIABETES": "diabetes",
}

BATCH = 500
DELETE_RANGE = 5000


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Falta la variable/secreto {name}")
    return value


def column_name(value: Any, index: int) -> str | None:
    text = unicodedata.normalize("NFKD", str(value or "")).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "_", text.strip()).strip("_").lower()
    # Cabeceras vacías (columnas de relleno del Excel) no existen en Supabase
    # y provocan PGRST204 si se envían como "columna_N".
    return text or None


def json_value(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, float) and value != value:
        return None
    if isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def read_sheet(ws: Any) -> list[dict[str, Any]]:
    rows = ws.iter_rows(values_only=True)
    try:
        headers = next(rows)
    except StopIteration:
        return []
    names: list[tuple[int, str]] = []
    used: dict[str, int] = {}
    for i, header in enumerate(headers):
        name = column_name(header, i)
        if name is None:
            continue
        used[name] = used.get(name, 0) + 1
        final = name if used[name] == 1 else f"{name}_{used[name]}"
        names.append((i, final))
    output = []
    for row in rows:
        if not any(value not in (None, "") for value in row):
            continue
        record = {
            name: json_value(row[i] if i < len(row) else None)
            for i, name in names
        }
        if record:
            output.append(record)
    return output


def drive_download(file_id: str, credentials_json: str) -> bytes:
    info = json.loads(credentials_json)
    credentials = service_account.Credentials.from_service_account_info(
        info, scopes=["https://www.googleapis.com/auth/drive.readonly"]
    )
    service = build("drive", "v3", credentials=credentials, cache_discovery=False)
    metadata = service.files().get(fileId=file_id, fields="name,mimeType,size").execute()
    mime = metadata.get("mimeType", "")
    name = metadata.get("name", file_id)
    if mime == "application/vnd.google-apps.spreadsheet":
        request = service.files().export_media(
            fileId=file_id,
            mimeType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    else:
        request = service.files().get_media(fileId=file_id)
    buffer = io.BytesIO()
    downloader = MediaIoBaseDownload(buffer, request)
    done = False
    while not done:
        _, done = downloader.next_chunk()
    raw = buffer.getvalue()
    if not raw.startswith(b"PK"):
        preview = raw[:120].decode("utf-8", errors="replace").replace("\\n", " ")
        raise RuntimeError(
            f"Drive no entregó un XLSX válido para {name} (mime={mime}). "
            f"Respuesta inicial: {preview}"
        )
    print(f"Archivo Drive: {name} ({mime}), {len(raw)} bytes")
    return raw


def supabase_request(base: str, key: str, method: str, table: str, **kwargs: Any) -> requests.Response:
    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    extra_headers = kwargs.pop("headers", None)
    if extra_headers:
        headers.update(extra_headers)
    return requests.request(method, f"{base}/rest/v1/{table}", headers=headers, timeout=120, **kwargs)


def filter_rows_to_schema(base: str, key: str, table: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Elimina columnas que no existen en Supabase antes de borrar datos.

    PostgREST rechaza el insert (PGRST204) si el payload trae una columna
    desconocida. Aquí se detecta con SELECT (400 = no existe) y se descartan
    esas claves antes del CLEAR, para no dejar la tabla vacía a medias.
    """
    if not rows:
        return rows
    candidatas = sorted({k for row in rows for k in row})
    validas: set[str] = set()
    pendientes = list(candidatas)
    while pendientes:
        response = supabase_request(
            base,
            key,
            "GET",
            table,
            params={"select": ",".join(pendientes), "limit": "1"},
        )
        if response.status_code < 300:
            validas.update(pendientes)
            break
        missing = None
        try:
            message = response.json().get("message", "")
        except Exception:
            message = response.text
        match = re.search(r"column\s+[\w.]+\.(\w+)\s+does not exist", message)
        if match:
            missing = match.group(1)
        if missing and missing in pendientes:
            pendientes.remove(missing)
            continue
        # Error no relacionado con columnas: mejor fallar antes de borrar.
        raise RuntimeError(
            f"{table}: no se pudo validar el esquema ({response.status_code}): {message[:500]}"
        )

    descartadas = sorted(set(candidatas) - validas)
    if descartadas:
        print(f"{table}: columnas del Excel ausentes en Supabase (se omiten): {', '.join(descartadas)}")
    filtradas = [{k: v for k, v in row.items() if k in validas} for row in rows]
    if not any(filtradas):
        raise RuntimeError(f"{table}: todas las columnas del Excel son desconocidas en Supabase")
    return filtradas


def count_table(base: str, key: str, table: str) -> int:
    response = supabase_request(
        base,
        key,
        "GET",
        table,
        headers={
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Prefer": "count=exact",
            "Range": "0-0",
        },
        params={"select": "_row_id"},
    )
    if response.status_code >= 300:
        raise RuntimeError(
            f"{table}: no se pudo contar la tabla ({response.status_code}): {response.text[:500]}"
        )
    content_range = response.headers.get("content-range", "")
    match = re.search(r"/(\d+)$", content_range)
    if not match:
        raise RuntimeError(f"{table}: Content-Range inválido al contar: {content_range!r}")
    return int(match.group(1))


def row_id_bound(base: str, key: str, table: str, descending: bool) -> int | None:
    response = supabase_request(
        base,
        key,
        "GET",
        table,
        params={
            "select": "_row_id",
            "order": f"_row_id.{'desc' if descending else 'asc'}",
            "limit": "1",
        },
    )
    if response.status_code >= 300:
        raise RuntimeError(
            f"{table}: no se pudo obtener límite de _row_id ({response.status_code}): {response.text[:500]}"
        )
    data = response.json()
    if not data:
        return None
    value = data[0].get("_row_id")
    return int(value) if value is not None else None


def clear_table_by_ranges(base: str, key: str, table: str) -> None:
    min_id = row_id_bound(base, key, table, False)
    max_id = row_id_bound(base, key, table, True)
    if min_id is None or max_id is None:
        print(f"{table}: tabla ya vacía")
        return

    print(f"{table}: limpiando _row_id {min_id}..{max_id} en bloques de {DELETE_RANGE}")
    start = min_id
    blocks = 0
    while start <= max_id:
        end = start + DELETE_RANGE
        response = supabase_request(
            base,
            key,
            "DELETE",
            table,
            headers={
                "apikey": key,
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "Prefer": "return=minimal",
            },
            params=[
                ("_row_id", f"gte.{start}"),
                ("_row_id", f"lt.{end}"),
            ],
        )
        if response.status_code >= 300:
            raise RuntimeError(
                f"{table}: error borrando rango {start}-{end - 1} "
                f"({response.status_code}): {response.text[:1000]}"
            )
        blocks += 1
        if blocks % 20 == 0:
            print(f"{table}: {blocks} bloques eliminados...")
        start = end

    remaining = row_id_bound(base, key, table, False)
    if remaining is not None:
        raise RuntimeError(f"{table}: quedaron filas después de la limpieza por rangos")
    print(f"{table}: limpieza completa en {blocks} bloques")


def unify_row_keys(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """PostgREST exige que todos los objetos del payload tengan las mismas claves (PGRST102)."""
    if not rows:
        return rows
    all_keys: set[str] = set()
    for row in rows:
        all_keys.update(row.keys())
    normalized = []
    for row in rows:
        normalized.append({k: row.get(k) for k in all_keys})
    return normalized


def replace_table(base: str, key: str, table: str, rows: list[dict[str, Any]]) -> None:
    # Evita COUNT(*) sobre tablas infladas: en SOAT superaba el statement timeout.
    # Validar columnas ANTES de borrar: un insert rechazado tras el CLEAR
    # dejaría la tabla vacía (así se perdió febriles en 2026-09-24).
    rows = unify_row_keys(filter_rows_to_schema(base, key, table, rows))
    clear_table_by_ranges(base, key, table)

    for start in range(0, len(rows), BATCH):
        payload = rows[start:start + BATCH]
        response = supabase_request(
            base,
            key,
            "POST",
            table,
            headers={
                "apikey": key,
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json",
                "Prefer": "return=minimal",
            },
            data=json.dumps(payload, ensure_ascii=False),
        )
        if response.status_code >= 300:
            raise RuntimeError(
                f"{table}: error insertando lote ({response.status_code}): {response.text[:1000]}"
            )

    final_count = count_table(base, key, table)
    if final_count != len(rows):
        raise RuntimeError(
            f"{table}: verificación final incorrecta; Master={len(rows)} Supabase={final_count}"
        )

    print(f"{table}: reemplazo OK, {final_count} filas exactas")


MESES_CORTOS = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"]


def _mes_desde_valor(valor: Any) -> str | None:
    if valor is None:
        return None
    if isinstance(valor, (datetime, date)):
        return MESES_CORTOS[valor.month - 1]
    texto = str(valor).strip()
    if not texto:
        return None
    if re.match(r"^\d{4}-\d{2}-\d{2}", texto):
        try:
            return MESES_CORTOS[datetime.fromisoformat(texto.replace("Z", "+00:00")).month - 1]
        except ValueError:
            return None
    dmy = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$", texto)
    if dmy:
        try:
            return MESES_CORTOS[date(int(dmy.group(3)), int(dmy.group(2)), int(dmy.group(1))).month - 1]
        except ValueError:
            return None
    if re.match(r"^\d+(\.\d+)?$", texto):
        serial = float(texto)
        if 20000 <= serial < 60000:
            dt = datetime(1899, 12, 30) + timedelta(days=int(serial))
            return MESES_CORTOS[dt.month - 1]
        numero = int(serial)
        if 1 <= numero <= 12:
            return MESES_CORTOS[numero - 1]
    return None


def completar_ingreso_febriles(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Completa ing_mes desde fecha_ing cuando el Master lo deja vacío."""
    completadas = 0
    for row in rows:
        if row.get("ing_mes"):
            continue
        mes = _mes_desde_valor(row.get("fecha_ing"))
        if mes:
            row["ing_mes"] = mes
            completadas += 1
    if completadas:
        print(f"febriles: ing_mes derivado de fecha_ing en {completadas} filas")
    return rows


DIABETES_COLUMNAS_CASOS = (
    "casos", "n_casos", "n_de_casos", "no_de_casos", "nro_casos", "nro_de_casos",
    "numero_casos", "numero_de_casos", "num_casos", "num_de_casos", "cantidad",
    "cantidad_de_casos", "total", "total_casos", "casos_confirmados", "n",
)
DIABETES_MESES_MAPA = {
    "ENE": "Ene", "ENERO": "Ene", "FEB": "Feb", "FEBRERO": "Feb",
    "MAR": "Mar", "MARZO": "Mar", "ABR": "Abr", "ABRIL": "Abr",
    "MAY": "May", "MAYO": "May", "JUN": "Jun", "JUNIO": "Jun",
    "JUL": "Jul", "JULIO": "Jul", "AGO": "Ago", "AGOSTO": "Ago",
    "SEP": "Sep", "SET": "Sep", "SEPTIEMBRE": "Sep", "SETIEMBRE": "Sep",
    "OCT": "Oct", "OCTUBRE": "Oct", "NOV": "Nov", "NOVIEMBRE": "Nov",
    "DIC": "Dic", "DICIEMBRE": "Dic",
}
DIABETES_TIPOS_CODIGO = {"1": "Tipo 1", "2": "Tipo 2", "3": "Gestacional", "4": "Otros"}


def _texto_ascii_mayus(valor: Any) -> str:
    texto = unicodedata.normalize("NFKD", str(valor or "")).encode("ascii", "ignore").decode()
    return re.sub(r"\s+", " ", texto).strip().upper()


def _entero_diabetes(valor: Any) -> int | None:
    if valor is None or isinstance(valor, bool):
        return None
    if isinstance(valor, (int, float)):
        return int(valor) if float(valor).is_integer() else None
    texto = str(valor).strip()
    if not texto:
        return None
    try:
        numero = float(texto)
    except ValueError:
        return None
    return int(numero) if numero.is_integer() else None


def _fecha_diabetes(valor: Any) -> date | None:
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if valor is None:
        return None
    texto = str(valor).strip()
    if not texto:
        return None
    iso = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})", texto)
    if iso:
        try:
            return date(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)))
        except ValueError:
            return None
    dmy = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})", texto)
    if dmy:
        try:
            return date(int(dmy.group(3)), int(dmy.group(2)), int(dmy.group(1)))
        except ValueError:
            return None
    if re.match(r"^\d+(\.\d+)?$", texto):
        serial = float(texto)
        if 20000 <= serial < 60000:
            return (datetime(1899, 12, 30) + timedelta(days=int(serial))).date()
    return None


def _mes_diabetes(valor: Any) -> str | None:
    if valor is None:
        return None
    if isinstance(valor, (datetime, date)):
        return MESES_CORTOS[valor.month - 1]
    texto = str(valor).strip()
    if not texto:
        return None
    if re.match(r"^\d{4}[-/]", texto):
        fecha = _fecha_diabetes(texto)
        return MESES_CORTOS[fecha.month - 1] if fecha else None
    numero = _entero_diabetes(texto)
    if numero is not None and 1 <= numero <= 12:
        return MESES_CORTOS[numero - 1]
    return DIABETES_MESES_MAPA.get(_texto_ascii_mayus(texto).replace(".", ""))


def _sexo_diabetes(valor: Any) -> str:
    s = _texto_ascii_mayus(valor).replace(".", "")
    if not s:
        return "No especificado"
    if s in ("F", "FEMENINO", "FEMENINA", "MUJER", "FEMALE", "2"):
        return "Femenino"
    if s in ("M", "MASCULINO", "MASCULINA", "HOMBRE", "VARON", "H", "MALE", "1"):
        return "Masculino"
    return s.capitalize()


def _tipo_diabetes(valor: Any) -> str:
    if valor is None or str(valor).strip() == "":
        return "No especificado"
    codigo = _entero_diabetes(valor)
    if codigo is not None and str(codigo) in DIABETES_TIPOS_CODIGO:
        return DIABETES_TIPOS_CODIGO[str(codigo)]
    bruto = re.sub(r"\s+", " ", str(valor).strip())
    s = _texto_ascii_mayus(bruto)
    if "GESTAC" in s:
        return "Gestacional"
    if "PREDIAB" in s or re.search(r"PRE\s*DIAB", s):
        return "Prediabetes"
    if re.search(r"(^| )1( |$)", s) or " I " in f" {s} " or any(t in s for t in ("TIPO1", "TIPO 1", "DM1", "DM 1", "T1DM")):
        return "Tipo 1"
    if re.search(r"(^| )2( |$)", s) or " II " in f" {s} " or any(t in s for t in ("TIPO2", "TIPO 2", "DM2", "DM 2", "T2DM")):
        return "Tipo 2"
    if any(t in s for t in ("OTRO", "OTRA", "SECUNDAR", "LADA", "MODY")):
        return "Otros"
    return bruto[:1].upper() + bruto[1:]


def parse_diabetes(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convierte la hoja DIABETES en filas agregadas (sin datos identificables).

    El Master puede traer:
    - Registros individuales (HIS): una fila por persona con ano, semana,
      fecha_cap, sexo y tdiabetes; se cuenta 1 caso por fila.
    - Filas ya agregadas (ano, mes, sexo, tipo y cantidad de casos): se respeta
      la columna de casos.
    En ambos casos se agrupa por (ano, mes, sexo, tipo) sumando casos, de modo
    que Supabase nunca recibe nombres, DNI ni otras columnas identificables.
    """
    if not rows:
        return []
    columnas = {k for fila in rows if isinstance(fila, dict) for k in fila}
    usa_casos = any(col in columnas for col in DIABETES_COLUMNAS_CASOS)
    buckets: dict[tuple[int, str, str, str], int] = {}
    descartadas = 0
    total_casos = 0
    for fila in rows:
        if not isinstance(fila, dict):
            continue
        fecha = _fecha_diabetes(fila.get("fecha_cap")) or _fecha_diabetes(fila.get("fecha_reg"))
        anio = _entero_diabetes(fila.get("ano"))
        if anio is None:
            anio = _entero_diabetes(fila.get("anio"))
        if anio is None and fecha:
            anio = fecha.year
        if anio is None or not 1900 <= anio <= 2100:
            descartadas += 1
            continue
        mes = _mes_diabetes(fila.get("mes"))
        if not mes and fecha:
            numero_mes = fecha.month
            if fecha.year == anio - 1 and numero_mes == 12:
                numero_mes = 1  # la S.E. 1 puede caer en los últimos días de diciembre
            elif fecha.year == anio + 1 and numero_mes == 1:
                numero_mes = 12
            mes = MESES_CORTOS[numero_mes - 1]
        sexo_valor = fila.get("sexo")
        if sexo_valor in (None, ""):
            sexo_valor = fila.get("genero")
        sexo = _sexo_diabetes(sexo_valor)
        tipo = _tipo_diabetes(fila.get("tdiabetes"))
        if tipo == "No especificado":
            for col in ("tipo_de_diabetes", "tipo_diabetes", "tipo_de_dm", "tipo", "clasificacion"):
                if fila.get(col) not in (None, ""):
                    tipo = _tipo_diabetes(fila.get(col))
                    break
        if usa_casos:
            bruto = next((fila.get(col) for col in DIABETES_COLUMNAS_CASOS if col in fila), None)
            if bruto is None or str(bruto).strip() == "":
                casos = 1
            else:
                try:
                    casos = max(0, int(round(float(str(bruto).strip().replace(",", "")))))
                except ValueError:
                    casos = 0
        else:
            casos = 1
        total_casos += casos
        clave = (anio, mes or "", sexo, tipo)
        buckets[clave] = buckets.get(clave, 0) + casos
    orden_mes = {m: i for i, m in enumerate(MESES_CORTOS)}
    orden_sexo = {"Femenino": 0, "Masculino": 1, "No especificado": 2}
    orden_tipo = {"Tipo 1": 0, "Tipo 2": 1, "Gestacional": 2, "Prediabetes": 3, "Otros": 4, "No especificado": 5}
    salida = []
    for clave in sorted(
        buckets,
        key=lambda k: (k[0], orden_mes.get(k[1], 99), orden_sexo.get(k[2], 9), orden_tipo.get(k[3], 9), k[3]),
    ):
        anio, mes, sexo, tipo = clave
        salida.append({
            "ano": str(anio),
            "mes": mes or None,
            "sexo": sexo,
            "tipo_de_diabetes": tipo,
            "casos": str(buckets[clave]),
        })
    print(
        f"diabetes: {len(rows)} fila(s) de origen -> {len(salida)} fila(s) agregadas "
        f"({total_casos} casos; {'columna de casos' if usa_casos else '1 caso por fila'}"
        + (f"; {descartadas} descartada(s) sin año válido" if descartadas else "") + ")"
    )
    return salida


def filtrar_filas_header_ano(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Descarta filas cabecera duplicadas como datos (ano='ANO', semana='SEMANA'...)."""
    limpias: list[dict[str, Any]] = []
    descartadas = 0
    for row in rows:
        valor = row.get("ano")
        if valor is None:
            limpias.append(row)
            continue
        texto = str(valor).strip()
        if not texto:
            limpias.append(row)
            continue
        try:
            anio = int(float(texto))
        except ValueError:
            descartadas += 1
            continue
        if 1900 <= anio <= 2100:
            limpias.append(row)
        else:
            descartadas += 1
    if descartadas:
        print(f"filas descartadas por ANO no numérico (cabecera duplicada): {descartadas}")
    return limpias


def main() -> int:
    file_id = required("GOOGLE_DRIVE_FILE_ID")
    base = required("SUPABASE_URL").rstrip("/")
    key = required("SUPABASE_SERVICE_ROLE_KEY")
    raw = drive_download(file_id, required("GOOGLE_SERVICE_ACCOUNT_JSON"))

    temp_path = None
    try:
        # Windows no permite que openpyxl lea un NamedTemporaryFile aún abierto.
        with tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False) as temp:
            temp.write(raw)
            temp_path = temp.name
        workbook = load_workbook(temp_path, read_only=True, data_only=True)
        sheetnames = set(workbook.sheetnames)
        parsed: dict[str, list[dict[str, Any]]] = {}

        missing_required = [sheet for sheet in REQUIRED_SHEETS if sheet not in sheetnames]
        if missing_required:
            raise RuntimeError(
                "Faltan hojas obligatorias del Master VEA: " + ", ".join(missing_required)
            )

        for sheet, table in REQUIRED_SHEETS.items():
            parsed[table] = read_sheet(workbook[sheet])

        if "febriles" in parsed:
            parsed["febriles"] = completar_ingreso_febriles(parsed["febriles"])

        optional_present = []
        optional_missing = []
        for sheet, table in OPTIONAL_SHEETS.items():
            if sheet in sheetnames:
                parsed[table] = read_sheet(workbook[sheet])
                optional_present.append(sheet)
            else:
                optional_missing.append(sheet)

        # DIABETES: el Master trae registros individuales (o filas agregadas);
        # se resume a (ano, mes, sexo, tipo, casos) para no guardar datos personales.
        if "diabetes" in parsed:
            parsed["diabetes"] = parse_diabetes(parsed["diabetes"])

        workbook.close()
    finally:
        if temp_path:
            os.unlink(temp_path)

    for table in list(parsed):
        antes = len(parsed[table])
        parsed[table] = filtrar_filas_header_ano(parsed[table])
        descartadas = antes - len(parsed[table])
        if descartadas:
            print(f"{table}: {descartadas} fila(s) cabecera descartada(s)")

    # Guard F6.41: una hoja presente pero vacía (0 filas válidas) no debe
    # vaciar la tabla en Supabase. En 2026-10-09 el Master de Drive llegó
    # con SOAT/VIH/TBC sin datos y el sync limpió las tablas exitosamente.
    vacias = [table for table, rows in parsed.items() if not rows]
    if vacias:
        requeridas_vacias = [t for t in vacias if t in REQUIRED_SHEETS.values()]
        if requeridas_vacias:
            raise RuntimeError(
                "Hojas obligatorias del Master sin filas válidas (se aborta "
                "para no vaciar Supabase): " + ", ".join(requeridas_vacias)
            )
        for table in vacias:
            print(f"AVISO: hoja opcional vacía; se omite {table} para conservar datos en Supabase")
            del parsed[table]

    print(
        "Excel descargado y validado:",
        ", ".join(f"{k}={len(v)}" for k, v in parsed.items()),
    )
    if optional_present:
        print("Hojas opcionales presentes:", ", ".join(optional_present))
    if optional_missing:
        print(
            "Hojas opcionales ausentes (no bloquean y no se modifican en Supabase):",
            ", ".join(optional_missing),
        )

    for table, rows in parsed.items():
        replace_table(base, key, table, rows)

    print("Sincronización VEA completada correctamente.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
