// PM2 processes on the Azure VM: web console (127.0.0.1:8090) and unified background agent.
module.exports = {
  apps: [
    {
      name: "hostguard-web",
      cwd: __dirname,
      script: "python3",
      args: "-u -m backend --host 127.0.0.1 --port 8090",
      interpreter: "none",
      env: { PYTHONUNBUFFERED: "1" },
    },
    {
      name: "hostguard-agent",
      cwd: __dirname,
      script: "python3",
      args: "-u run_all.py",
      interpreter: "none",
      env: { PYTHONUNBUFFERED: "1" },
    },
  ],
};
