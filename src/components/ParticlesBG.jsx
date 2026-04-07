import Particles from "react-tsparticles";

function ParticlesBG() {
  return (
    <Particles
      options={{
        background: { color: "#020617" },
        fpsLimit: 60,
        particles: {
          number: { value: 80 },
          color: { value: "#22c55e" },
          links: {
            enable: true,
            color: "#22c55e",
            distance: 120
          },
          move: {
            enable: true,
            speed: 1
          },
          size: {
            value: { min: 1, max: 3 }
          }
        }
      }}
      style={{
        position: "absolute",
        top: 0,
        left: 0
      }}
    />
  );
}

export default ParticlesBG;