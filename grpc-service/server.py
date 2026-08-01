from concurrent import futures
import os
import time

import grpc
import items_pb2
import items_pb2_grpc

from prometheus_client import (
    Counter,
    Histogram,
    start_http_server,
)
from pymongo import MongoClient, ASCENDING, DESCENDING


# ---------------------------------------------------------
# Application configuration
# ---------------------------------------------------------

MONGO_URI = os.getenv(
    "MONGO_URI",
    "mongodb://localhost:27017",
)

METRICS_PORT = int(
    os.getenv(
        "METRICS_PORT",
        "9103",
    )
)

CA_CERT = os.getenv(
    "CA_CERT",
    "/certs/ca.crt",
)

GRPC_SERVER_CERT = os.getenv(
    "GRPC_SERVER_CERT",
    "/certs/grpc-service.crt",
)

GRPC_SERVER_KEY = os.getenv(
    "GRPC_SERVER_KEY",
    "/certs/grpc-service.key",
)


# ---------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------

GRPC_REQUESTS = Counter(
    "grpc_requests_total",
    "Total gRPC requests",
    ["method", "status"],
)

GRPC_REQUEST_DURATION = Histogram(
    "grpc_request_duration_seconds",
    "gRPC request duration",
    ["method"],
)

ITEMS_CREATED = Counter(
    "items_created_total",
    "Total number of items created",
)


# ---------------------------------------------------------
# MongoDB setup
# ---------------------------------------------------------

client = MongoClient(MONGO_URI)

db = client["itemsdb"]
collection = db["items"]

collection.create_index(
    [("id", ASCENDING)],
    unique=True,
)


# ---------------------------------------------------------
# Helper functions
# ---------------------------------------------------------

def read_bytes(path: str) -> bytes:
    """
    Read a certificate or private-key file as bytes.
    """
    with open(path, "rb") as file:
        return file.read()


def next_numeric_id():
    latest = collection.find_one(
        {},
        sort=[("id", DESCENDING)],
    )

    if latest is None:
        return 1

    return int(latest["id"]) + 1


def validate_create_request(request):
    if not request.name.strip():
        return "Item name required"

    if not request.status.strip():
        return "Status required"

    if request.status not in [
        "lost",
        "found",
        "claimed",
    ]:
        return "Invalid status"

    if not request.category.strip():
        return "Category required"

    return None


def begin_grpc_metrics(method_name):
    start = time.perf_counter()

    def finish(status):
        duration = time.perf_counter() - start

        GRPC_REQUEST_DURATION.labels(
            method_name
        ).observe(duration)

        GRPC_REQUESTS.labels(
            method_name,
            status,
        ).inc()

    return finish


# ---------------------------------------------------------
# gRPC service implementation
# ---------------------------------------------------------

class ItemService(
    items_pb2_grpc.ItemServiceServicer
):

    def GetItemById(self, request, context):
        finish = begin_grpc_metrics(
            "GetItemById"
        )

        try:
            print(
                f"GetItemById called with ID={request.id}",
                flush=True,
            )

            doc = collection.find_one(
                {"id": request.id},
                {"_id": False},
            )

            if doc is None:
                context.set_code(
                    grpc.StatusCode.NOT_FOUND
                )
                context.set_details(
                    "Item not found"
                )

                finish("NOT_FOUND")

                return items_pb2.Item()

            finish("OK")

            return items_pb2.Item(
                id=doc["id"],
                name=doc["name"],
                status=doc["status"],
                category=doc["category"],
            )

        except Exception as exc:
            context.set_code(
                grpc.StatusCode.INTERNAL
            )
            context.set_details(str(exc))

            finish("INTERNAL")

            return items_pb2.Item()

    def ListItems(self, request, context):
        print(
            "ListItems called",
            flush=True,
        )

        for doc in collection.find(
            {},
            {"_id": False},
        ):
            yield items_pb2.Item(
                id=doc["id"],
                name=doc["name"],
                status=doc["status"],
                category=doc["category"],
            )

    def AddItems(
        self,
        request_iterator,
        context,
    ):
        print(
            "AddItems called",
            flush=True,
        )

        finish = begin_grpc_metrics(
            "AddItems"
        )

        created = 0

        for request in request_iterator:
            error = validate_create_request(
                request
            )

            if error:
                finish(
                    "INVALID_ARGUMENT"
                )

                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    error,
                )

            new_id = next_numeric_id()

            collection.insert_one(
                {
                    "id": new_id,
                    "name": request.name,
                    "status": request.status,
                    "category": request.category,
                }
            )

            created += 1
            ITEMS_CREATED.inc()

        finish("OK")

        return items_pb2.AddItemsResult(
            created_count=created,
            total_count=collection.count_documents(
                {}
            ),
        )

    def ChatAboutItems(
        self,
        request_iterator,
        context,
    ):
        print(
            "ChatAboutItems called",
            flush=True,
        )

        for msg in request_iterator:
            yield items_pb2.ChatMessage(
                sender="LostFoundServer",
                text=f"Reply: {msg.text}",
                sequence=msg.sequence,
            )


# ---------------------------------------------------------
# Start secure gRPC server
# ---------------------------------------------------------

def serve():
    server = grpc.server(
        futures.ThreadPoolExecutor(
            max_workers=10
        )
    )

    items_pb2_grpc.add_ItemServiceServicer_to_server(
        ItemService(),
        server,
    )

    server_credentials = grpc.ssl_server_credentials(
        private_key_certificate_chain_pairs=[
            (
                read_bytes(GRPC_SERVER_KEY),
                read_bytes(GRPC_SERVER_CERT),
            )
        ],
        root_certificates=read_bytes(
            CA_CERT
        ),
        require_client_auth=True,
    )

    server.add_secure_port(
        "[::]:50051",
        server_credentials,
    )

    server.start()

    start_http_server(
        METRICS_PORT
    )

    print(
        "Secure gRPC server running on port 50051",
        flush=True,
    )

    print(
        "Mutual TLS client authentication is required",
        flush=True,
    )

    print(
        f"Metrics server running on port {METRICS_PORT}",
        flush=True,
    )

    server.wait_for_termination()


if __name__ == "__main__":
    serve()