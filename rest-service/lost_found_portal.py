import logging
import os
import time
from datetime import datetime

import grpc
import items_pb2
import items_pb2_grpc
import jwt

from flask import Flask, Response, g, jsonify, request
from jwt import PyJWKClient
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Histogram,
    generate_latest,
)
from pybreaker import CircuitBreakerError
from reliability import BackendUnavailable, protected_call


logging.basicConfig(level=logging.INFO)
app = Flask(__name__)


# ---------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------

HTTP_REQUESTS = Counter(
    "http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
)

HTTP_REQUEST_DURATION = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "endpoint"],
    buckets=(
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1,
        2,
        5,
    ),
)


# ---------------------------------------------------------
# Application configuration
# ---------------------------------------------------------

SERVICE_NAME = os.getenv(
    "SERVICE_NAME",
    "university-lost-found-portal",
)

reports = {}
next_id = 1


# ---------------------------------------------------------
# JWT / OpenID Connect configuration
# ---------------------------------------------------------

JWKS_URL = os.getenv(
    "JWKS_URL",
    (
        "http://localhost:8088/realms/dsa-lab/"
        "protocol/openid-connect/certs"
    ),
)

JWT_ISSUER = os.getenv(
    "JWT_ISSUER",
    "http://localhost:8088/realms/dsa-lab",
)

JWT_AUDIENCE = os.getenv(
    "JWT_AUDIENCE",
    "rest-api",
)

_jwks_client = PyJWKClient(JWKS_URL)


# ---------------------------------------------------------
# Common helper functions
# ---------------------------------------------------------

def error_response(code, message, status):
    return jsonify(
        {
            "error": {
                "code": code,
                "message": message,
            }
        }
    ), status


def extract_bearer_token(auth_header: str) -> str | None:
    prefix = "Bearer "

    if not auth_header.startswith(prefix):
        return None

    token = auth_header[len(prefix):].strip()
    return token or None


def verify_access_token(token: str) -> dict:
    signing_key = _jwks_client.get_signing_key_from_jwt(token).key

    return jwt.decode(
        token,
        signing_key,
        algorithms=["RS256"],
        audience=JWT_AUDIENCE,
        issuer=JWT_ISSUER,
    )


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as file:
        return file.read()


def read_json_body():
    if not request.is_json:
        return None, error_response(
            "unsupported_media_type",
            "Content-Type must be application/json.",
            415,
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return None, error_response(
            "invalid_json",
            "Request body must be a valid JSON object.",
            400,
        )

    return data, None


def timestamp():
    return datetime.utcnow().isoformat() + "Z"


def route_pattern():
    if request.url_rule is None:
        return "unknown"

    return request.url_rule.rule


def validate_report_input(data, is_update=False):
    name = data.get("name")

    if not is_update and (
        not isinstance(name, str)
        or not name.strip()
    ):
        return (
            "Field 'name' is required and must be "
            "a non-empty string."
        )

    category = data.get("category")

    if not is_update and (
        not isinstance(category, str)
        or not category.strip()
    ):
        return (
            "Field 'category' is required and must be "
            "a non-empty string."
        )

    status = data.get("status")

    if not is_update and (
        not isinstance(status, str)
        or status.strip()
        not in {"lost", "found", "claimed"}
    ):
        return (
            "Field 'status' is required and must be one of: "
            "lost, found, claimed."
        )

    location = data.get("location")

    if not is_update and (
        not isinstance(location, str)
        or not location.strip()
    ):
        return (
            "Field 'location' is required and must be "
            "a non-empty string."
        )

    reporter = data.get("reporter")

    if not is_update and (
        not isinstance(reporter, str)
        or not reporter.strip()
    ):
        return (
            "Field 'reporter' is required and must be "
            "a non-empty string."
        )

    if status == "found":
        finder = data.get("finder")

        if (
            not isinstance(finder, str)
            or not finder.strip()
        ):
            return (
                "Field 'finder' is required for items "
                "with status 'found'."
            )

    if status == "claimed":
        claimed_by = data.get("claimed_by")

        if (
            not isinstance(claimed_by, str)
            or not claimed_by.strip()
        ):
            return (
                "Field 'claimed_by' is required for items "
                "with status 'claimed'."
            )

    return None


# ---------------------------------------------------------
# JWT protection
# ---------------------------------------------------------

@app.before_request
def metrics_start_timer():
    request._metrics_start_time = time.perf_counter()


@app.before_request
def require_valid_token():
    if request.path in ("/health", "/metrics"):
        return None

    token = extract_bearer_token(
        request.headers.get(
            "Authorization",
            "",
        )
    )

    if token is None:
        return error_response(
            "missing_token",
            "Bearer token is required.",
            401,
        )

    try:
        claims = verify_access_token(token)

    except jwt.PyJWTError as exc:
        app.logger.warning(
            "JWT validation failed: %s",
            exc,
        )

        return error_response(
            "invalid_token",
            str(exc),
            401,
        )

    g.user = claims.get(
        "preferred_username",
        claims.get("sub"),
    )

    g.roles = claims.get(
        "realm_access",
        {},
    ).get(
        "roles",
        [],
    )

    app.logger.info(
        "Authenticated user=%s roles=%s",
        g.user,
        g.roles,
    )

    return None


@app.after_request
def metrics_record(response):
    if request.endpoint != "metrics":
        endpoint = route_pattern()

        start_time = getattr(
            request,
            "_metrics_start_time",
            time.perf_counter(),
        )

        duration = time.perf_counter() - start_time

        HTTP_REQUEST_DURATION.labels(
            request.method,
            endpoint,
        ).observe(duration)

        HTTP_REQUESTS.labels(
            request.method,
            endpoint,
            str(response.status_code),
        ).inc()

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response



# ---------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------

@app.get("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "service": SERVICE_NAME,
        }
    ), 200


@app.get("/metrics")
def metrics():
    return Response(
        generate_latest(),
        mimetype=CONTENT_TYPE_LATEST,
    )


# ---------------------------------------------------------
# Reports endpoints
# ---------------------------------------------------------

@app.get("/reports")
def list_reports():
    status = request.args.get("status")
    location = request.args.get("location")
    category = request.args.get("category")

    filtered = list(reports.values())

    if status:
        filtered = [
            report
            for report in filtered
            if report["status"] == status
        ]

    if location:
        filtered = [
            report
            for report in filtered
            if report["location"].lower()
            == location.lower()
        ]

    if category:
        filtered = [
            report
            for report in filtered
            if report["category"].lower()
            == category.lower()
        ]

    return jsonify(filtered), 200


@app.get("/reports/lost")
def list_lost_reports():
    result = [
        report
        for report in reports.values()
        if report["status"] == "lost"
    ]

    return jsonify(result), 200


@app.get("/reports/found")
def list_found_reports():
    result = [
        report
        for report in reports.values()
        if report["status"] == "found"
    ]

    return jsonify(result), 200


@app.get("/reports/claims")
def list_claimed_reports():
    result = [
        report
        for report in reports.values()
        if report["status"] == "claimed"
    ]

    return jsonify(result), 200


@app.post("/reports")
def create_report():
    global next_id

    data, problem = read_json_body()

    if problem is not None:
        return problem

    validation_error = validate_report_input(data)

    if validation_error is not None:
        return error_response(
            "validation_error",
            validation_error,
            400,
        )

    status = data["status"].strip()

    report = {
        "id": next_id,
        "name": data["name"].strip(),
        "category": data["category"].strip(),
        "status": status,
        "location": data["location"].strip(),
        "reporter": data["reporter"].strip(),
        "finder": (
            data.get("finder", "").strip()
            if status == "found"
            else ""
        ),
        "claim_requester": data.get(
            "claim_requester",
            "",
        ).strip(),
        "claimed_by": (
            data.get(
                "claimed_by",
                "",
            ).strip()
            if status == "claimed"
            else ""
        ),
        "approved_by": data.get(
            "approved_by",
            "",
        ),
        "created_at": timestamp(),
        "updated_at": timestamp(),
    }

    reports[next_id] = report
    next_id += 1

    app.logger.info(
        "Created report id=%s by user=%s",
        report["id"],
        g.user,
    )

    return jsonify(report), 201


@app.get("/reports/<int:report_id>")
def get_report(report_id):
    if report_id not in reports:
        return error_response(
            "not_found",
            f"Report with id {report_id} not found.",
            404,
        )

    return jsonify(reports[report_id]), 200


@app.put("/reports/<int:report_id>")
def update_report(report_id):
    if report_id not in reports:
        return error_response(
            "not_found",
            f"Report with id {report_id} not found.",
            404,
        )

    data, problem = read_json_body()

    if problem is not None:
        return problem

    validation_error = validate_report_input(
        data,
        is_update=True,
    )

    if validation_error is not None:
        return error_response(
            "validation_error",
            validation_error,
            400,
        )

    report = reports[report_id]

    fields = [
        "name",
        "category",
        "status",
        "location",
        "reporter",
        "finder",
        "claim_requester",
        "claimed_by",
        "approved_by",
    ]

    for field in fields:
        if (
            field in data
            and isinstance(
                data[field],
                str,
            )
        ):
            report[field] = data[field].strip()

    report["updated_at"] = timestamp()

    app.logger.info(
        "Updated report id=%s by user=%s",
        report_id,
        g.user,
    )

    return jsonify(report), 200


@app.delete("/reports/<int:report_id>")
def delete_report(report_id):
    if report_id not in reports:
        return error_response(
            "not_found",
            f"Report with id {report_id} not found.",
            404,
        )

    del reports[report_id]

    app.logger.info(
        "Deleted report id=%s by user=%s",
        report_id,
        g.user,
    )

    return "", 204


@app.post("/reports/<int:report_id>/claim")
def claim_report(report_id):
    if report_id not in reports:
        return error_response(
            "not_found",
            f"Report with id {report_id} not found.",
            404,
        )

    report = reports[report_id]

    if report["status"] != "found":
        return error_response(
            "invalid_status",
            "Only found items can be claimed.",
            400,
        )

    data, problem = read_json_body()

    if problem is not None:
        return problem

    claimer = data.get("claimer")

    if (
        not isinstance(claimer, str)
        or not claimer.strip()
    ):
        return error_response(
            "validation_error",
            (
                "Field 'claimer' is required and must be "
                "a non-empty string."
            ),
            400,
        )

    report["status"] = "claimed"
    report["claim_requester"] = claimer.strip()
    report["claimed_by"] = claimer.strip()
    report["updated_at"] = timestamp()

    return jsonify(report), 200


@app.post("/reports/<int:report_id>/approve")
def approve_claim(report_id):
    if report_id not in reports:
        return error_response(
            "not_found",
            f"Report with id {report_id} not found.",
            404,
        )

    report = reports[report_id]

    if report["status"] != "claimed":
        return error_response(
            "invalid_status",
            (
                "Only claimed items can be "
                "approved by admin."
            ),
            400,
        )

    data, problem = read_json_body()

    if problem is not None:
        return problem

    admin = data.get("admin")

    if (
        not isinstance(admin, str)
        or not admin.strip()
    ):
        return error_response(
            "validation_error",
            (
                "Field 'admin' is required and must be "
                "a non-empty string."
            ),
            400,
        )

    report["approved_by"] = admin.strip()
    report["updated_at"] = timestamp()

    return jsonify(report), 200


# ---------------------------------------------------------
# Secure gRPC client with mutual TLS
# ---------------------------------------------------------

CA_CERT = os.getenv(
    "CA_CERT",
    "/certs/ca.crt",
)

REST_CLIENT_CERT = os.getenv(
    "REST_CLIENT_CERT",
    "/certs/rest-client.crt",
)

REST_CLIENT_KEY = os.getenv(
    "REST_CLIENT_KEY",
    "/certs/rest-client.key",
)

GRPC_TARGET = os.getenv(
    "GRPC_TARGET",
    "grpc-service:50051",
)

channel_credentials = grpc.ssl_channel_credentials(
    root_certificates=read_bytes(CA_CERT),
    private_key=read_bytes(REST_CLIENT_KEY),
    certificate_chain=read_bytes(
        REST_CLIENT_CERT
    ),
)

channel = grpc.secure_channel(
    GRPC_TARGET,
    channel_credentials,
)

stub = items_pb2_grpc.ItemServiceStub(
    channel
)


@app.post("/items")
def create_item():
    data, problem = read_json_body()

    if problem is not None:
        return problem

    if (
        "name" not in data
        or "status" not in data
        or "category" not in data
    ):
        return error_response(
            "validation_error",
            "name, status and category required",
            400,
        )

    def grpc_operation():
        request_message = (
            items_pb2.CreateItemRequest(
                name=data["name"].strip(),
                status=data["status"].strip(),
                category=data["category"].strip(),
            )
        )

        return stub.AddItems(
            iter([request_message]),
            timeout=1.0,
        )

    try:
        result = protected_call(
            grpc_operation
        )

    except CircuitBreakerError:
        return error_response(
            "backend_unavailable",
            "gRPC unavailable",
            503,
        )

    except BackendUnavailable:
        return error_response(
            "backend_failure",
            "gRPC failed",
            502,
        )

    app.logger.info(
        "Item created through mTLS gRPC by user=%s",
        g.user,
    )

    return jsonify(
        {
            "message": "created through gRPC",
            "created_count": result.created_count,
            "total_count": result.total_count,
        }
    ), 201


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True,
    )