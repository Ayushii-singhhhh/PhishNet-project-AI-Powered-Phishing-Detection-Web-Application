import React from "react";
import { useNavigate } from "react-router-dom";
import Navbar from "../components/Navbar";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from "recharts";

const data = [
  { x: 0, ANN: 0, RF: 0, SVM: 0 },
  { x: 0.2, ANN: 0.6, RF: 0.5, SVM: 0.4 },
  { x: 0.4, ANN: 0.75, RF: 0.7, SVM: 0.6 },
  { x: 0.6, ANN: 0.85, RF: 0.8, SVM: 0.75 },
  { x: 0.8, ANN: 0.95, RF: 0.9, SVM: 0.88 },
  { x: 1, ANN: 1, RF: 1, SVM: 1 }
];

function Metrics() {
  const navigate = useNavigate();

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
        width: "850px",
        background: "#0f172a",
        padding: "30px",
        borderRadius: "15px",
        boxShadow: "0 0 20px rgba(0,255,255,0.2)"
      }}>
        <h1 style={{ textAlign: "center" }}>Model Metrics</h1>

        <ResponsiveContainer width="100%" height={350}>
          <LineChart data={data}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="x" />
            <YAxis />
            <Tooltip />
            <Legend />
            <Line dataKey="ANN" stroke="#22c55e" />
            <Line dataKey="RF" stroke="#3b82f6" />
            <Line dataKey="SVM" stroke="#ef4444" />
          </LineChart>
        </ResponsiveContainer>

        <button onClick={() => navigate("/predict")}>← Back</button>
        <button onClick={() => navigate("/performance")}>Next →</button>
      </div>
    </div>
  );
}

export default Metrics;