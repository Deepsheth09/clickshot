# Dropline (friends-only chat)

Profiles with a unique ID, search by ID, friend requests, and chat only between friends. Installable as an app (PWA).
Built by @DeepSheth

## Environment variables (Render > Environment)
- `MONGODB_URI`  your MongoDB Atlas connection string. Required so accounts and chats survive restarts.
  Without it the app stores data in a local file, which Render wipes on every restart/redeploy.
- `MONGODB_DB`   optional database name (default `dropline`).

## Run locally
    npm install
    npm start
