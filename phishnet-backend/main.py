from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import joblib
import numpy as np

# from tensorflow.keras.models import load_model  # optional (skip for now)

app = FastAPI()

# ✅ Allow React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ✅ Load models safely
rf_model = joblib.load("models/rf_model.pkl")
svm_model = joblib.load("models/svm_model.pkl")
scaler = joblib.load("models/scaler.pkl")
pca = joblib.load("models/pca.pkl")

# ❌ Skip ANN for now (tensorflow issue)
# ann_model = load_model("models/ann_model.h5")


# ✅ Home route
@app.get("/")
def home():
    return {"message": "PhishNet API running"}


# ✅ Prediction route
@app.post("/predict")
def predict(data: dict):
    try:
        # ✅ Convert features to float
        features = np.array(data["features"], dtype=float).reshape(1, -1)
        model_type = data["model"]

        # ✅ Preprocessing
        features = scaler.transform(features)
        features = pca.transform(features)

        # ✅ Model selection
        if model_type == "Random Forest":
            result = int(rf_model.predict(features)[0])

        elif model_type == "SVM":
            result = int(svm_model.predict(features)[0])

        elif model_type == "ANN":
            return {"error": "ANN not supported (tensorflow not installed)"}

        else:
            return {"error": "Invalid model"}

        return {"result": result}

    except Exception as e:
        return {"error": str(e)}