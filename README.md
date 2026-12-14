# PizzaHub Server

Backend REST API for **PizzaHub**, built with **Node.js**, **Express.js**, and **MongoDB**. Handles JWT authentication, role-based access (`customer`, `vendor`, `admin`), menu approval workflows, and orders.

## Tech Stack

- **Runtime & Framework:** Node.js, Express.js
- **Database:** MongoDB
- **Authentication:** JSON Web Tokens (JWT)
- **Deployment:** Vercel

## Environment Variables

Create a `.env` file in the root directory (do not commit `.env` to Git):

```env
PORT=5000
MONGODB_URI=your_mongodb_connection_string
JWT_SECRET=your_jwt_secret
CLIENT_URL=http://localhost:3000
STRIPE_SECRET_KEY=your_stripe_secret_key
