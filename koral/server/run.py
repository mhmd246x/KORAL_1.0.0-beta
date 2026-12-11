"""Start the central API with mandatory TLS and client-certificate verification."""
import argparse
import ssl
import uvicorn


def main():
    parser = argparse.ArgumentParser(prog="koral-server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", required=True, help="Server TLS certificate PEM")
    parser.add_argument("--key", required=True, help="Server private key PEM")
    parser.add_argument("--client-ca", required=True, help="CA bundle used to verify Agent client certificates")
    args = parser.parse_args()
    uvicorn.run(
        "koral.server.app:app", host=args.host, port=args.port,
        ssl_certfile=args.cert, ssl_keyfile=args.key,
        ssl_ca_certs=args.client_ca, ssl_cert_reqs=ssl.CERT_REQUIRED,
        proxy_headers=False, server_header=False,
    )


if __name__ == "__main__":
    main()
