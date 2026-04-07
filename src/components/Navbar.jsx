import { useNavigate } from "react-router-dom";

function Navbar() {
  const navigate = useNavigate();

  return (
    <div style={{
      position: "absolute",
      top: "20px",
      right: "30px",
      display: "flex",
      gap: "10px"
    }}>
      <button style={btn} onClick={() => navigate("/")}>Home</button>
      <button style={btn} onClick={() => navigate("/predict")}>Predict</button>
      <button style={btn} onClick={() => navigate("/metrics")}>Metrics</button>
      <button style={btn} onClick={() => navigate("/performance")}>Performance</button>
    </div>
  );
}

const btn = {
  padding: "8px 12px",
  borderRadius: "6px",
  border: "none",
  background: "#1e293b",
  color: "white",
  cursor: "pointer"
};

export default Navbar;