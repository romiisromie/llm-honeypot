import os

import uvicorn


def main() -> None:
    uvicorn.run(
        "honeypot.app:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        server_header=False,
    )


if __name__ == "__main__":
    main()
