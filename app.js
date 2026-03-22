require('dotenv').config();
const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const basicAuth = require('express-basic-auth');
const cookieParser = require('cookie-parser');
const { IpFilter } = require('express-ipfilter');
const jwt = require('jsonwebtoken');
const users = require('./stores/users');
const { randomUUID } = require('node:crypto');

const app = express();

app.use(express.json());
app.use(cookieParser());

const SECRET = process.env.JWT_SECRET; // jwt secret key
const seed = randomUUID(); // used for logout

// static oil data
const oilPrices = {
    market: 'Global Energy Exchange',
    last_updated: '2026-03-15T12:55:00Z',
    currency: 'USD',
    data: [
        {
            symbol: 'WTI',
            name: 'West Texas Intermediate',
            price: 78.45,
            change: 0.12
        },
        {
            symbol: 'BRENT',
            name: 'Brent Crude',
            price: 82.30,
            change: -0.05
        },
        {
            symbol: 'NAT_GAS',
            name: 'Natural Gas',
            price: 2.15,
            change: 0.02
        }
    ]
};

// allow only localhost ip
const ips = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];
app.use(IpFilter(ips, { mode: 'allow' })); // block other ip

// allow only local origin
app.use(cors({
    origin: 'http://localhost:3000'
}));

// rate limit 10 req per 1 min
const option = {
    windowMs: 1 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many requests from this IP, please try again after 1 minute'
};
app.use(rateLimit(option));

// check user from users.js
const checker = (username, password) => {
    const user = users.find(u => u.username === username && u.password === password);
    return !!user;
};

// basic auth for dashboard
const dashboardAuth = basicAuth({
    authorizer: checker,
    challenge: true,
    realm: seed.toString()
});

// jwt middleware for api
function tokenAuth(req, res, next) {
    const header = req.headers.authorization;

    if (!header || !header.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Missing bearer token' });
    }

    const token = header.split(' ')[1];

    try {
        const decoded = jwt.verify(token, SECRET); // verify token
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(403).json({ error: 'Invalid token' });
    }
}

app.get('/', (req, res) => {
    res.send(`
        <html>
        <head>
            <title>Energy API</title>
            <style>
                body {
                    font-family: Arial;
                    background: #f4f4f4;
                    padding: 40px;
                }
                .box {
                    max-width: 400px;
                    margin: auto;
                    background: white;
                    padding: 20px;
                    border-radius: 10px;
                }
                h1 {
                    margin-top: 0;
                }
                a {
                    display: inline-block;
                    margin-top: 10px;
                    padding: 8px 12px;
                    background: #333;
                    color: white;
                    text-decoration: none;
                    border-radius: 5px;
                }
                .logout {
                    background: red;
                }
                code {
                    display: block;
                    background: #eee;
                    padding: 6px;
                    margin-top: 5px;
                    border-radius: 5px;
                }
            </style>
        </head>

        <body>
            <div class="box">
                <h1>Energy API</h1>

                <b>Dashboard</b>
                <code>username: admin</code>
                <code>password: supersecret</code>
                <a href="/dashboard">Open Dashboard</a>

                <br><br>

                <a class="logout" href="/logout">Logout</a>
            </div>
        </body>
        </html>
    `);
});

// login route to generate jwt
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    const user = users.find(u => u.username === username && u.password === password);

    if (!user) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    // create token with user info
    const token = jwt.sign(
        {
            username: user.username,
            permission: user.permission
        },
        SECRET,
        { expiresIn: '1h' }
    );

    res.json({ token });
});

// protected api route
app.get('/api/oil-prices', tokenAuth, (req, res) => {
    res.json(oilPrices);
});

// dashboard with basic auth
app.get('/dashboard', dashboardAuth, (req, res) => {
    res.cookie('server-instance', seed.toString()); // store session cookie

    const rows = oilPrices.data.map(item => `
        <tr>
            <td>${item.symbol}</td>
            <td>${item.name}</td>
            <td>${item.price}</td>
            <td>${item.change}</td>
        </tr>
    `).join('');

    res.send(`
        <html>
        <head>
            <title>Energy Dashboard</title>
            <style>
                body {
                    font-family: Arial;
                    padding: 30px;
                    background: #f4f4f4;
                }
                .container {
                    max-width: 800px;
                    margin: auto;
                    background: white;
                    padding: 20px;
                    border-radius: 10px;
                }
                table {
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 20px;
                }
                th, td {
                    border: 1px solid #ccc;
                    padding: 10px;
                }
                th {
                    background: #222;
                    color: white;
                }
                a {
                    display: inline-block;
                    margin-top: 20px;
                    background: red;
                    color: white;
                    padding: 10px;
                    text-decoration: none;
                }
            </style>
        </head>
        <body>
            <div class="container">
                <h1>${oilPrices.market}</h1>
                <p>Last Updated: ${oilPrices.last_updated}</p>

                <table>
                    <tr>
                        <th>Symbol</th>
                        <th>Name</th>
                        <th>Price</th>
                        <th>Change</th>
                    </tr>
                    ${rows}
                </table>

                <a href="/logout">Logout</a>
            </div>
        </body>
        </html>
    `);
});

// logout by clearing cookie
app.get('/logout', (req, res) => {
    res.clearCookie('server-instance');
    res.set('WWW-Authenticate', `Basic realm="${randomUUID()}"`);
    return res.status(401).send('Logged out');
});

app.listen(3000, () => {
    console.log('Server is running at http://localhost:3000');
});