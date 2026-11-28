// Everything under /api is handled by the reminder server (the "daily" worker in server/),
// reached through a service binding so the app and its API share one address.
export const onRequest = ({ request, env }) => env.API.fetch(request);
