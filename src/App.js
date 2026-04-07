import { BrowserRouter as Router, Routes, Route } from "react-router-dom";
import Intro from "./pages/Intro";
import Predict from "./pages/Predict";
import Metrics from "./pages/Metrics";
import Performance from "./pages/Performance";

function App() {
  return (
    <Router>
      <Routes>
        <Route path="/" element={<Intro />} />
        <Route path="/predict" element={<Predict />} />
        <Route path="/metrics" element={<Metrics />} />
        <Route path="/performance" element={<Performance />} />
      </Routes>
    </Router>
  );
}

export default App;