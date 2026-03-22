# Express Middleware Assignment

## Features

- IP filtering (only allow localhost)
- CORS restricted to local origin
- Rate limiting (10 requests per 1 minute)
- JWT protection for /api/oil-prices
- Basic Auth for /dashboard
- Logout route

## Credentials

Dashboard (/dashboard)  
username: admin  
password: supersecret  

JWT Login  
POST /login with:
{
  "username": "admin",
  "password": "supersecret"
}

Use the token in:
Authorization: Bearer <token>