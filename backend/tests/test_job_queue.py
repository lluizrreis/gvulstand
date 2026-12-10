"""
Unit Tests for GvulStand Native Job Queue & Background Import System (Opção A)
"""
import os
import io
import pytest
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from app.main import app
from app.database import SessionLocal, init_db
from app import models
from app.services.job_queue import (
    claim_next_queued_job,
    process_next_queued_job,
    enqueue_csv_job,
    enqueue_api_sync_job,
)

SAMPLE_NESSUS_CSV = """Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output
10001,CVE-2023-1234,9.8,Critical,192.168.10.50,tcp,443,OpenSSL Remote Code Execution,OpenSSL is vulnerable to RCE,A buffer overflow allows remote attackers to execute arbitrary code.,Upgrade to OpenSSL 3.0.8,https://openssl.org,Remote host returned version 1.0.1
10002,CVE-2022-5678,7.5,High,192.168.10.50,tcp,80,Apache HTTP Server Vulnerability,Apache Web Server flaw,Information disclosure issue in mod_proxy.,Update Apache HTTP Server,https://httpd.apache.org,Apache 2.4.49 detected
10003,,5.3,Medium,192.168.10.60,tcp,22,SSH Weak MAC Algorithms,Weak MAC algorithms supported,The SSH server is configured to allow weak MAC algorithms.,Disable weak MAC algorithms,https://ssh.com,hmac-md5 supported
"""


@pytest.fixture(scope="module")
def client():
    init_db()
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def auth_headers(client):
    res = client.post("/api/auth/login", json={"username": "Admin", "password": "Admin"})
    assert res.status_code == 200, f"Login failed: {res.text}"
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def test_group(client, auth_headers):
    db = SessionLocal()
    group = db.query(models.AssetGroup).filter(models.AssetGroup.name == "Fila Test Group").first()
    if not group:
        group = models.AssetGroup(
            name="Fila Test Group",
            description="Grupo de teste para validação de Fila de Trabalhos",
            network_range="192.168.10.0/24"
        )
        db.add(group)
        db.commit()
        db.refresh(group)
    gid = group.id
    db.close()
    return gid


def test_job_enqueue_and_listing(client, auth_headers, test_group):
    """Verifica enfileiramento e listagem de jobs com metadados e badges."""
    db = SessionLocal()
    user = db.query(models.User).filter(models.User.role == "admin").first()

    # Cria arquivo temporário de teste
    test_path = "/tmp/test_queue_sample.csv"
    with open(test_path, "w", encoding="utf-8") as f:
        f.write(SAMPLE_NESSUS_CSV)

    job = enqueue_csv_job(
        db=db,
        asset_group_id=test_group,
        filename="test_queue_sample.csv",
        file_path=test_path,
        file_size_bytes=len(SAMPLE_NESSUS_CSV),
        current_user=user,
        scan_name="Queue Test Scan",
        scan_type="baseline"
    )
    job_id = job.id
    db.close()

    # 1. Consulta detalhes do job
    res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["id"] == job_id
    assert data["status"] in ["queued", "running", "completed"]
    assert data["job_type"] == "csv_upload"
    assert data["job_type_label"] == "Upload CSV Nessus"
    assert data["asset_group_id"] == test_group

    # 2. Listagem geral de jobs
    res_list = client.get("/api/jobs?limit=20", headers=auth_headers)
    assert res_list.status_code == 200
    jobs_list = res_list.json()
    assert any(j["id"] == job_id for j in jobs_list)


def test_process_next_queued_csv_job(client, auth_headers, test_group):
    """Executa o processamento do job e valida criação dos dados de scan e vulnerabilidades."""
    db = SessionLocal()
    user = db.query(models.User).filter(models.User.role == "admin").first()

    test_path = "/tmp/test_queue_exec.csv"
    with open(test_path, "w", encoding="utf-8") as f:
        f.write(SAMPLE_NESSUS_CSV)

    job = enqueue_csv_job(
        db=db,
        asset_group_id=test_group,
        filename="test_queue_exec.csv",
        file_path=test_path,
        file_size_bytes=len(SAMPLE_NESSUS_CSV),
        current_user=user,
        scan_name="Scan Executado pela Fila",
        scan_type="baseline"
    )
    job_id = job.id
    db.close()

    # Aguarda o worker em background processar ou processa manualmente
    import time
    for _ in range(15):
        res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
        if res.status_code == 200 and res.json()["status"] in ["completed", "failed"]:
            break
        time.sleep(0.3)

    res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "completed"
    assert data["status_label"] == "Concluído"
    assert data["progress_percent"] == 100
    assert data["hosts_count"] == 2
    assert data["findings_count"] == 3
    assert data["scan_id"] is not None

    # Valida no banco de dados que o Scan e as Vulnerabilidades foram criados corretamente
    db = SessionLocal()
    scan = db.query(models.Scan).filter(models.Scan.id == data["scan_id"]).first()
    assert scan is not None
    assert scan.total_hosts == 2
    assert scan.total_findings == 3
    assert scan.critical_count == 1
    assert scan.high_count == 1
    assert scan.medium_count == 1
    db.close()


def test_cancel_and_retry_job(client, auth_headers, test_group):
    """Testa cancelamento de job em fila e posterior reenfileiramento (retry)."""
    db = SessionLocal()
    user = db.query(models.User).filter(models.User.role == "admin").first()

    # Cria diretamente no banco com status 'queued' sem disparar notify para testar a rota de cancelamento
    job = models.ImportJob(
        job_type="csv_upload",
        status="queued",
        progress_percent=0,
        progress_message="Na fila...",
        asset_group_id=test_group,
        created_by_user_id=user.id,
        created_by_username=user.username,
        filename="cancel_test.csv",
        file_path="/tmp/nonexistent.csv",
        file_size_bytes=100
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    job_id = job.id
    db.close()

    # 1. Cancelar
    res_cancel = client.post(f"/api/jobs/{job_id}/cancel", headers=auth_headers)
    assert res_cancel.status_code == 200
    assert res_cancel.json()["success"] is True

    # Verifica status
    res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
    assert res.json()["status"] == "cancelled"

    # 2. Reenfileirar (Retry)
    res_retry = client.post(f"/api/jobs/{job_id}/retry", headers=auth_headers)
    assert res_retry.status_code == 200
    assert res_retry.json()["status"] == "queued"


def test_async_upload_endpoint(client, auth_headers, test_group):
    """Testa o endpoint /api/scans/upload com async_mode=true."""
    csv_bytes = SAMPLE_NESSUS_CSV.encode("utf-8")
    files = {"file": ("async_scan.csv", csv_bytes, "text/csv")}
    data = {
        "asset_group_id": str(test_group),
        "scan_name": "Async Scan via Endpoint",
        "scan_type": "baseline",
        "async_mode": "true"
    }

    res = client.post("/api/scans/upload", files=files, data=data, headers=auth_headers)
    assert res.status_code == 202
    resp_data = res.json()
    assert "job_id" in resp_data
    assert resp_data["status"] == "queued"
    assert resp_data["job_type"] == "csv_upload"

    job_id = resp_data["job_id"]

    # Aguarda o worker em background processar
    import time
    for _ in range(15):
        job_res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
        if job_res.status_code == 200 and job_res.json()["status"] in ["completed", "failed"]:
            break
        time.sleep(0.3)

    # Valida conclusão
    job_res_after = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
    assert job_res_after.json()["status"] == "completed"
    assert job_res_after.json()["findings_count"] == 3


def test_api_sync_enqueue_background(client, auth_headers, test_group):
    """Testa o endpoint /api/integrations/{id}/sync-now?background=true."""
    db = SessionLocal()
    integ = models.ScannerIntegration(
        asset_group_id=test_group,
        name="Tenable Queue Test",
        scanner_type="tenable_io",
        api_endpoint="https://cloud.tenable.com",
        access_key="test_access",
        secret_key="test_secret",
        schedule_type="manual"
    )
    db.add(integ)
    db.commit()
    db.refresh(integ)
    integ_id = integ.id
    db.close()

    # Dispara com background=true
    res = client.post(f"/api/integrations/{integ_id}/sync-now?background=true", headers=auth_headers)
    assert res.status_code == 202
    data = res.json()
    assert "job_id" in data
    assert data["job_type"] == "api_sync"
    assert data["status"] == "queued"

    job_id = data["job_id"]
    job_res = client.get(f"/api/jobs/{job_id}", headers=auth_headers)
    assert job_res.status_code == 200
    assert job_res.json()["job_type"] == "api_sync"


def test_streaming_parse_nessus_csv_file_encodings_and_multiline(tmp_path):
    """Valida o parser em streaming via arquivo com UTF-8 BOM, CP1252 e campos multilinhas com e sem aspas."""
    from app.services.parser_nessus import parse_nessus_csv_file

    # 1. Arquivo em CP1252 com acentuação pt-BR e quebras de linha dentro de aspas (incluindo linha começando por número)
    cp1252_csv = (
        "Plugin ID;CVE;CVSS3 Base Score;Risk;IP Address;Protocol;Port;Name;Synopsis;Description;Solution;See Also;Plugin Output\r\n"
        '100464;CVE-2017-0144;9.8;Critical;10.20.30.40;tcp;445;Execução Remota SMBv1;Serviço vulnerável;"Descrição em múltiplas\r\n'
        '445; linha interna dentro de aspas que não deve quebrar registro\r\n'
        'Correção obrigatória.";Aplicar atualização MS17-010;;Saída detalhada\r\n'
        "100465;;5.3;Medium;10.20.30.41;tcp;22;Algoritmos SSH Fracos;Configuração fraca;Texto sem aspas\r\n"
        "com continuação na linha seguinte;Desativar CBC;;hmac-md5 habilitado\r\n"
    )
    cp1252_file = tmp_path / "scan_cp1252.csv"
    cp1252_file.write_bytes(cp1252_csv.encode("cp1252"))

    parsed = parse_nessus_csv_file(str(cp1252_file))
    assert len(parsed["hosts"]) == 2
    assert len(parsed["findings"]) == 2
    assert parsed["stats"]["critical_count"] == 1
    assert parsed["stats"]["medium_count"] == 1
    crit_finding = [f for f in parsed["findings"] if f["plugin_id"] == "100464"][0]
    assert "Execução Remota SMBv1" in crit_finding["plugin_name"]
    assert "Correção obrigatória." in crit_finding["description"]

    # 2. Arquivo UTF-8 com BOM
    utf8_bom_file = tmp_path / "scan_utf8_bom.csv"
    utf8_bom_file.write_bytes(b"\xef\xbb\xbf" + SAMPLE_NESSUS_CSV.encode("utf-8"))
    parsed_bom = parse_nessus_csv_file(str(utf8_bom_file))
    assert len(parsed_bom["findings"]) == 3


def test_upload_exceeding_max_size_returns_413_and_cleans_up(client, auth_headers, test_group, monkeypatch):
    """Garante retorno HTTP 413 em pt-BR e remoção do arquivo parcial quando o CSV excede MAX_UPLOAD_SIZE_MB."""
    from app.config import settings

    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_MB", 1)
    before_files = set(os.listdir(settings.UPLOAD_FOLDER))

    # Gera payload > 1 MB (~1.2 MB)
    header = "Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output\n"
    row = "10001,CVE-2023-1234,9.8,Critical,192.168.10.50,tcp,443,OpenSSL RCE,Synopsis," + ("A" * 1024) + ",Upgrade,https://openssl.org,Output\n"
    oversized_bytes = (header + (row * 1150)).encode("utf-8")
    assert len(oversized_bytes) > 1024 * 1024

    files = {"file": ("oversized_test_scan.csv", oversized_bytes, "text/csv")}
    data = {
        "asset_group_id": str(test_group),
        "scan_name": "Scan Acima do Limite",
        "scan_type": "baseline",
        "async_mode": "true"
    }

    res = client.post("/api/scans/upload", files=files, data=data, headers=auth_headers)
    assert res.status_code == 413
    assert "excede o tamanho máximo permitido de 1 MB" in res.json()["detail"]

    after_files = set(os.listdir(settings.UPLOAD_FOLDER))
    leaked = [f for f in (after_files - before_files) if "oversized_test_scan.csv" in f]
    assert leaked == []

