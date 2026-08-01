# Lab 5 – Security Notes

## 1. Secure Request Path

Client
    │
    │ HTTPS
    ▼
Traefik Gateway
    │
    │ Forward Request
    ▼
REST Service
    │
    │ Validate JWT (Keycloak)
    │
    │ Mutual TLS (mTLS)
    ▼
gRPC Service
    │
    ▼
MongoDB

The client sends an HTTPS request to the Traefik gateway. Traefik forwards the request to the REST service. The REST service validates the JWT access token issued by Keycloak. If the token is valid, the REST service communicates with the gRPC service using Mutual TLS (mTLS). The gRPC service accesses MongoDB and returns the response through the REST service and Traefik back to the client.

---

# 2. Certificates Generated

### Root Certificate Authority

**ca.crt**

Used to sign all certificates used in the application.

### Traefik HTTPS Certificate

**gateway.crt**

Used by Traefik to provide HTTPS communication with clients.

### Traefik Private Key

**gateway.key**

Private key corresponding to the gateway certificate.

### gRPC Server Certificate

**grpc-service.crt**

Used by the gRPC server to prove its identity.

### gRPC Server Private Key

**grpc-service.key**

Private key of the gRPC server.

### REST Client Certificate

**rest-client.crt**

Used by the REST service when connecting securely to the gRPC server.

### REST Client Private Key

**rest-client.key**

Private key of the REST client certificate.

---

# 3. JWT Claims Verified

The REST service validates the following JWT claims before accepting a request:

- Signature
- Issuer (iss)
- Audience (aud)
- Expiration time (exp)
- Bearer token format

After successful validation, the authenticated user's preferred username and assigned roles are extracted from the JWT.

---

# 4. Mutual TLS

Without mTLS, only the client verifies the server identity.

With Mutual TLS:

- the REST service verifies the gRPC server certificate;
- the gRPC server verifies the REST client certificate.

This prevents unauthorized services from communicating with the gRPC backend.

---

# 5. Threat Simulations

## Threat Simulation 1 – Missing JWT

Request was sent without an Authorization header.

Result:

- HTTP 401 Unauthorized
- Error code: missing_token

The REST service correctly rejected the request.

---

## Threat Simulation 2 – Tampered JWT

The access token was modified before sending.

Result:

- HTTP 401 Unauthorized
- Error message: Signature verification failed

JWT validation successfully detected the modified token.

---

## Threat Simulation 3 – mTLS Failure

The REST client certificate was intentionally removed or replaced.

Result:

- Bad Gateway / Backend unavailable

The REST service could not establish a secure connection with the gRPC server until the correct client certificate was restored.

---

# 6. Curiosity Extension

The implemented curiosity extension adds the following security header to every HTTP response:

X-Content-Type-Options: nosniff

This prevents browsers from MIME-type sniffing and improves HTTP response security by ensuring browsers always respect the declared Content-Type.

---

# 7. Defense in Depth

This laboratory demonstrates the concept of defense in depth by combining several independent security mechanisms. HTTPS protects communication between the client and the gateway. JWT authentication ensures that only authenticated users can access protected REST endpoints. Mutual TLS protects communication between internal microservices by requiring both the client and the server to authenticate each other. Finally, secure HTTP headers provide additional browser-side protection. Using multiple security layers significantly improves the overall security of the distributed application.