from fastapi import FastAPI

app = FastAPI(
    title="SecureStart API",
    description="Cybersecurity assessment platform for small businesses",
    version="1.0.0"
)

@app.get("/")
def home():
    return {
        "message": "Welcome to SecureStart!",
        "status": "API is running"
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }