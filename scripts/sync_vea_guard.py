#!/usr/bin/env python3
"""Guarda de sincronización VEA: solo publica cuando el archivo de Google Drive cambió.

Si la tabla de control (vea_sync_control) no está disponible (permisos/grants
pendientes), se degrada con fail-open: sincroniza igual para no bloquear el
reflejo de datos y avisa por stderr.
"""
from __future__ import annotations
import hashlib
import io
import json
import os
import sys
from datetime import datetime, timezone

import requests
from google.oauth2 import service_account
from googleapiclient.discovery import build

FILE_ID = os.environ["GOOGLE_DRIVE_FILE_ID"]
BASE = os.environ["SUPABASE_URL"].rstrip("/")
KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
CREDS = os.environ["GOOGLE_SERVICE_ACCOUNT_JSON"]

def sb(method, table, **kwargs):
    headers = {"apikey": KEY, "Authorization": f"Bearer {KEY}", "Content-Type": "application/json"}
    extra = kwargs.pop("headers", {})
    headers.update(extra)
    return requests.request(method, f"{BASE}/rest/v1/{table}", headers=headers, timeout=120, **kwargs)

def drive_service():
    info = json.loads(CREDS)
    creds = service_account.Credentials.from_service_account_info(
        info, scopes=["https://www.googleapis.com/auth/drive.readonly"]
    )
    return build("drive", "v3", credentials=creds, cache_discovery=False)

def _instante(valor):
    """Normaliza una marca de tiempo de Drive o Supabase a datetime UTC.

    Drive devuelve ``2026-12-01T16:02:05.492Z`` y PostgREST/Postgres entrega el
    mismo instante como ``2026-12-01 16:02:05.492+00``. Comparar esas cadenas
    nunca coincide y provoca una sincronización completa en cada ciclo; por eso
    se comparan los instantes, no el texto.
    """
    if not valor:
        return None
    texto = str(valor).strip()
    if texto.endswith("Z"):
        texto = texto[:-1] + "+00:00"
    texto = texto.replace(" ", "T", 1)
    try:
        fecha = datetime.fromisoformat(texto)
    except ValueError:
        return None
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return fecha.astimezone(timezone.utc)

def leer_control():
    """Fila de control actual o None si la tabla no está disponible (fail-open)."""
    try:
        current = sb("GET", "vea_sync_control", params={
            "select": "source_modified_time,source_sha256,last_status",
            "id": "eq.1",
        })
        current.raise_for_status()
        filas = current.json()
        return filas[0] if filas else {}
    except Exception as exc:
        print(
            f"VEA_SYNC_CONTROL_NO_DISPONIBLE: {exc}; se omite el control de cambios "
            "y se sincroniza de todas formas (fail-open).",
            file=sys.stderr,
        )
        return None

def registrar_control(payload, contexto):
    """Actualiza (o crea) vea_sync_control sin bloquear el flujo si falla."""
    try:
        update = sb(
            "PATCH",
            "vea_sync_control",
            params={"id": "eq.1"},
            data=json.dumps(payload),
            headers={"Prefer": "return=representation"},
        )
        update.raise_for_status()
        filas = update.json() if update.content else []
        if isinstance(filas, list) and not filas:
            # La fila de control no existía: crearla para que el próximo ciclo
            # pueda detectar que el Master no cambió y saltar la sincronización.
            insert = sb(
                "POST",
                "vea_sync_control",
                data=json.dumps([{"id": 1, **payload}]),
                headers={"Prefer": "return=representation"},
            )
            insert.raise_for_status()
            print(f"VEA_SYNC_CONTROL_{contexto}_CREADO")
        else:
            print(f"VEA_SYNC_CONTROL_{contexto}_OK")
    except Exception as exc:
        print(
            f"VEA_SYNC_CONTROL_{contexto}_NO_REGISTRADO: {exc}",
            file=sys.stderr,
        )

def main():
    service = drive_service()
    meta = service.files().get(fileId=FILE_ID, fields="id,name,mimeType,modifiedTime,size,md5Checksum").execute()
    modified = meta.get("modifiedTime")
    if not modified:
        raise RuntimeError("Google Drive no devolvió modifiedTime.")

    row = leer_control()
    force_sync = os.environ.get("VEA_FORCE_SYNC", "").strip().lower() in {"1", "true", "yes"}
    # Comparar también el contenido (md5 de Drive). Asi se detecta un Excel
    # reemplazado aunque conserve la misma fecha de modificacion.
    md5 = (meta.get("md5Checksum") or "").strip().lower() or None
    control_coincide = (
        row is not None
        and _instante(row.get("source_modified_time")) is not None
        and _instante(row.get("source_modified_time")) == _instante(modified)
        and (md5 is None or (row.get("source_sha256") or "").strip().lower() == md5)
    )
    if (
        not force_sync
        and control_coincide
        and row.get("last_status") == "success"
    ):
        print(f"VEA_SYNC_SKIP: sin cambios en Google Drive desde {modified} (md5 {md5 or 'no disponible'}).")
        return 0
    if force_sync:
        print("VEA_SYNC_FORCE: ejecución solicitada por cambio de lógica o despacho manual.")

    print(f"VEA_SYNC_CHANGE: Drive modificado {modified} (md5 {md5 or 'no disponible'}); ejecutando sincronización completa.")
    from sync_vea import main as sync_main
    try:
        result = sync_main()
        registrar_control({
            "source_file_id": FILE_ID,
            "source_modified_time": modified,
            "source_sha256": md5,
            "last_success_at": datetime.now(timezone.utc).isoformat(),
            "last_status": "success",
            "last_message": f"Sincronización automática OK: {meta.get('name', FILE_ID)}",
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }, "SUCCESS")
        return int(result or 0)
    except Exception as exc:
        registrar_control({
            "source_file_id": FILE_ID,
            "source_modified_time": modified,
            "source_sha256": md5,
            "last_status": "error",
            "last_message": str(exc)[:1000],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }, "ERROR")
        raise

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise
