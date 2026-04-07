import { useState } from "react";
import { useNavigate } from "react-router-dom";
import Navbar from "../components/Navbar";

function Predict() {
  const navigate = useNavigate();

  const [model, setModel] = useState("Random Forest");
  const [features, setFeatures] = useState(Array(6).fill(""));
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleChange = (index, value) => {
    const newFeatures = [...features];
    newFeatures[index] = value;
    setFeatures(newFeatures);
  };

  const handlePredict = async () => {
    if (features.some((f) => f === "")) {
      alert("Please fill all features");
      return;
    }

    try {
      setLoading(true);
      setResult(null);

      const response = await fetch("http://127.0.0.1:8000/predict", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model: model,
          features: features.map(Number)
        })
      });

      const data = await response.json();

      if (data.result === 1) {
        setResult("Phishing");
      } else {
        setResult("Legitimate");
      }

    } catch (error) {
      console.error(error);
      alert("Backend error!");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: "100vh",
      background: "linear-gradient(to right, #0f172a, #020617)",
      display: "flex",
      justifyContent: "center",
      alignItems: "center",
      color: "white"
    }}>
<Navbar />
      <div style={{
        background: "#0f172a",
        padding: "40px",
        borderRadius: "15px",
        width: "500px",
        boxShadow: "0 0 20px rgba(0,255,255,0.2)"
      }}>

        <h1 style={{ textAlign: "center", marginBottom: "20px" }}>
          PhishNet
        </h1>

        <div>
          <h3>Select Model</h3>
          <div style={{ display: "flex", gap: "10px", marginTop: "10px" }}>
            {["Random Forest", "SVM"].map((m) => (
              <button
                key={m}
                onClick={() => setModel(m)}
                style={{
                  flex: 1,
                  padding: "10px",
                  borderRadius: "8px",
                  border: "none",
                  cursor: "pointer",
                  backgroundColor: model === m ? "#22c55e" : "#1e293b",
                  color: "white"
                }}
              >
                {m}
              </button>
            ))}
          </div>
        </div>

        <div style={{ marginTop: "20px" }}>
          <h3>Enter Features</h3>
          <div style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: "10px",
            marginTop: "10px"
          }}>
            {features.map((val, index) => (
              <input
                key={index}
                type="number"
                placeholder={`Feature ${index + 1}`}
                value={val}
                onChange={(e) => handleChange(index, e.target.value)}
                style={{
                  padding: "10px",
                  borderRadius: "8px",
                  border: "none",
                  backgroundColor: "#020617",
                  color: "white"
                }}
              />
            ))}
          </div>
        </div>

        <button
          onClick={handlePredict}
          disabled={loading}
          style={{
            marginTop: "20px",
            width: "100%",
            padding: "12px",
            borderRadius: "10px",
            border: "none",
            background: loading ? "#475569" : "linear-gradient(to right, #22c55e, #06b6d4)",
            color: "white",
            cursor: "pointer"
          }}
        >
          {loading ? "Predicting..." : "Run Prediction"}
        </button>

        {result && (
          <div style={{
            marginTop: "20px",
            padding: "15px",
            borderRadius: "10px",
            textAlign: "center",
            backgroundColor: result === "Legitimate" ? "#064e3b" : "#7f1d1d"
          }}>
            {result === "Legitimate"
              ? "✅ Legitimate Website"
              : "⚠️ Phishing Website"}
          </div>
        )}

        <button
          onClick={() => navigate("/metrics")}
          style={{
            marginTop: "20px",
            width: "100%",
            padding: "10px",
            borderRadius: "8px",
            border: "none",
            background: "#1e293b",
            color: "white"
          }}
        >
          View Metrics →
        </button>

      </div>
    </div>
  );
}

export default Predict;