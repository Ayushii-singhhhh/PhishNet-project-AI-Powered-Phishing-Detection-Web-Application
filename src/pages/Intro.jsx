import { useNavigate } from "react-router-dom";

function Intro() {
  const navigate = useNavigate();

  const handleClick = () => {
    setTimeout(() => {
      navigate("/predict");
    }, 400);
  };

  return (
    <div
      style={{
        height: "100vh",
        display: "flex",
        justifyContent: "center",
        alignItems: "center",
        background: "linear-gradient(to right, #020617, #0f172a)",
        color: "white",
        flexDirection: "column"
      }}
    >
      <h1
        onClick={handleClick}
        style={{
          fontSize: "70px",
          cursor: "pointer",
          color: "#22c55e",
          letterSpacing: "6px",
          transition: "0.3s",
          animation: "fadeIn 1.5s ease-in-out"
        }}
        onMouseOver={(e) => (e.target.style.transform = "scale(1.1)")}
        onMouseOut={(e) => (e.target.style.transform = "scale(1)")}
      >
        PhishNet
      </h1>

      <button
        onClick={handleClick}
        style={{
          marginTop: "30px",
          fontSize: "40px",
          cursor: "pointer",
          background: "transparent",
          border: "none",
          color: "#22c55e",
          animation: "bounce 1.5s infinite"
        }}
      >
        ↓
      </button>

      <style>
        {`
        @keyframes fadeIn {
          from { opacity: 0; transform: scale(0.8); }
          to { opacity: 1; transform: scale(1); }
        }

        @keyframes bounce {
          0%, 100% { transform: translateY(0); }
          50% { transform: translateY(10px); }
        }
        `}
      </style>
    </div>
  );
}

export default Intro;