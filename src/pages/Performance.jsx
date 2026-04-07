import React from "react";
import { useNavigate } from "react-router-dom";
import Navbar from "../components/Navbar";

const metrics = [
  { name: "Accuracy", ANN: 96, RF: 94, SVM: 92 },
  { name: "Precision", ANN: 95, RF: 93, SVM: 91 },
  { name: "Recall", ANN: 94, RF: 92, SVM: 90 },
  { name: "F1 Score", ANN: 95, RF: 93, SVM: 91 }
];

function Performance() {
  const navigate = useNavigate();

  return (
    <div style={{
      minHeight: "100vh",
      background: "linear-gradient(to right, #0f172a, #020617)",
      color: "white",
      display: "flex",
      justifyContent: "center",
      alignItems: "center",
      position: "relative"
    }}>

      <Navbar />

      <div style={{
        width: "900px",
        background: "#0f172a",
        padding: "30px",
        borderRadius: "15px",
        boxShadow: "0 0 20px rgba(0,255,255,0.2)"
      }}>

        <h1 style={{ textAlign: "center", marginBottom: "30px" }}>
          Model Performance
        </h1>

        {/* TABLE */}
        <table style={{
          width: "100%",
          borderCollapse: "collapse",
          textAlign: "center"
        }}>
          <thead>
            <tr style={{ background: "#020617" }}>
              <th style={cell}>Metric</th>
              <th style={cell}>ANN</th>
              <th style={cell}>Random Forest</th>
              <th style={cell}>SVM</th>
            </tr>
          </thead>

          <tbody>
            {metrics.map((item, i) => (
              <tr key={i}>
                <td style={cell}>{item.name}</td>
                <td style={cell}>{item.ANN}%</td>
                <td style={cell}>{item.RF}%</td>
                <td style={cell}>{item.SVM}%</td>
              </tr>
            ))}
          </tbody>
        </table>

        {/* BARS */}
        <div style={{ marginTop: "30px" }}>
          <h3>Accuracy Comparison</h3>

          <Bar label="ANN" value={96} color="#22c55e" />
          <Bar label="Random Forest" value={94} color="#3b82f6" />
          <Bar label="SVM" value={92} color="#ef4444" />
        </div>

        {/* NAV */}
        <div style={{
          marginTop: "25px",
          display: "flex",
          justifyContent: "space-between"
        }}>
          <button onClick={() => navigate("/metrics")} style={btn}>
            ← Back
          </button>

          <button onClick={() => navigate("/predict")} style={btn}>
            Go to Predict →
          </button>
        </div>

      </div>
    </div>
  );
}

const cell = {
  padding: "12px",
  borderBottom: "1px solid #334155"
};

const btn = {
  padding: "10px 20px",
  borderRadius: "8px",
  border: "none",
  background: "#1e293b",
  color: "white",
  cursor: "pointer"
};

function Bar({ label, value, color }) {
  return (
    <div style={{ marginBottom: "15px" }}>
      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <span>{label}</span>
        <span>{value}%</span>
      </div>

      <div style={{
        width: "100%",
        height: "10px",
        background: "#1e293b",
        borderRadius: "5px"
      }}>
        <div style={{
          width: `${value}%`,
          height: "100%",
          background: color,
          borderRadius: "5px"
        }} />
      </div>
    </div>
  );
}

export default Performance;