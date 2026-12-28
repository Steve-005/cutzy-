export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Backend health check
    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "CUTZY backend is running!",
        database: env.DB ? "Connected" : "Not connected"
      });
    }

    // Serve the existing website
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("CUTZY backend is running!");
  }
};
