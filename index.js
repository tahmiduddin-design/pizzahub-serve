const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
require('dotenv').config();
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();
const port = process.env.PORT || 5000;
const clientUrl = (process.env.CLIENT_URL || 'https://pizzahub-client-blush.vercel.app').replace(/\/+$/, '');

const allowedOrigins = [
  'http://localhost:3000',
  'https://pizzahub-client-blush.vercel.app',
  'https://pizzahub-client-git-main-hello-game.vercel.app',
  clientUrl,
].filter(Boolean);

const toObjectId = (id) => {
  if (!id) return null;
  if (id instanceof ObjectId) return id;
  return ObjectId.isValid(id) ? new ObjectId(id) : null;
};

const corsOptions = {
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
};

app.use(cors(corsOptions));
app.options('*', cors(corsOptions));

// MongoDB Connection
const client = new MongoClient(process.env.MONGODB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

let db;
let usersCollection;
let menuItemsCollection;
let ordersCollection;
let transactionsCollection;

async function connectDB() {
  if (db) return db;
  try {
    await client.connect();
    db = client.db('pizzaHubDB');
    usersCollection = db.collection('users');
    menuItemsCollection = db.collection('menuItems');
    ordersCollection = db.collection('orders');
    transactionsCollection = db.collection('transactions');
    console.log('Connected to MongoDB (pizzaHubDB)');
    return db;
  } catch (err) {
    console.error('MongoDB Connection Error:', err);
    throw err;
  }
}

// STRIPE WEBHOOK (Must be BEFORE express.json)
app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  try {
    await connectDB();

    if (event.type === 'checkout.session.completed') {
      const session = event.data.object;
      const vendorObjectId = toObjectId(session.metadata?.vendorId);

      if (vendorObjectId) {
        await transactionsCollection.insertOne({
          vendorId: vendorObjectId,
          plan: 'premium',
          amount: (session.amount_total || 0) / 100,
          currency: session.currency,
          stripeSessionId: session.id,
          stripeSubscriptionId: session.subscription || null,
          status: 'paid',
          createdAt: new Date(),
        });

        const expiresAt = new Date();
        expiresAt.setMonth(expiresAt.getMonth() + 1);

        await usersCollection.updateOne(
          { _id: vendorObjectId },
          {
            $set: {
              subscriptionPlan: 'premium',
              subscriptionExpiresAt: expiresAt,
            },
          }
        );
      }
    }

    res.json({ received: true });
  } catch (err) {
    console.error('Webhook processing error:', err);
    res.status(500).send({ message: 'Webhook failed' });
  }
});

app.use(express.json());

// Ensure DB ready for API routes
app.use(async (req, res, next) => {
  try {
    await connectDB();
    next();
  } catch (err) {
    res.status(500).send({ message: 'Database connection error' });
  }
});

// MIDDLEWARES
const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).send({ message: 'Unauthorized access' });

  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).send({ message: 'Unauthorized access' });

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).send({ message: 'Invalid or expired token' });
    req.user = decoded;
    next();
  });
};

const verifyActiveUser = async (req, res, next) => {
  const user = await usersCollection.findOne({ email: req.user.email });
  if (!user) return res.status(404).send({ message: 'User not found' });
  if (user.isBlocked) return res.status(403).send({ message: 'Your account is blocked' });
  req.dbUser = user;
  next();
};

const verifyAdmin = (req, res, next) => {
  if (req.dbUser.role !== 'admin') return res.status(403).send({ message: 'Forbidden: Admin only' });
  next();
};

const verifyVendor = (req, res, next) => {
  if (req.dbUser.role !== 'vendor') return res.status(403).send({ message: 'Forbidden: Vendor only' });
  next();
};

const verifyCustomer = (req, res, next) => {
  if (req.dbUser.role !== 'customer') return res.status(403).send({ message: 'Forbidden: Customer only' });
  next();
};

// AUTH & USER ROUTES
app.post('/jwt', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).send({ message: 'Email is required' });

  const user = await usersCollection.findOne({ email });
  if (!user) return res.status(404).send({ message: 'User not found' });

  const token = jwt.sign(
    { email: user.email, role: user.role, id: user._id },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );
  res.send({ token, user });
});

app.post('/users', async (req, res) => {
  const { name, email, image, role, businessName } = req.body;
  if (!email) return res.status(400).send({ message: 'Email is required' });

  const existingUser = await usersCollection.findOne({ email });
  if (existingUser) return res.send(existingUser);

  const safeRole = role === 'vendor' ? 'vendor' : 'customer';
  const newUser = {
    name,
    email,
    image: image || '',
    role: safeRole,
    isBlocked: false,
    businessName: safeRole === 'vendor' ? (businessName || name) : '',
    subscriptionPlan: 'free',
    subscriptionExpiresAt: null,
    createdAt: new Date(),
  };

  const result = await usersCollection.insertOne(newUser);
  res.send({ ...newUser, _id: result.insertedId });
});

app.get('/users/me', verifyToken, verifyActiveUser, async (req, res) => {
  res.send(req.dbUser);
});

app.patch('/users/profile', verifyToken, verifyActiveUser, async (req, res) => {
  const { name, image, businessName } = req.body;
  const updateDoc = { $set: { name, image } };
  if (req.dbUser.role === 'vendor' && businessName) {
    updateDoc.$set.businessName = businessName;
  }
  const result = await usersCollection.updateOne({ _id: req.dbUser._id }, updateDoc);
  res.send(result);
});

// PUBLIC MENU ROUTES
app.get('/menu', async (req, res) => {
  const { search, category, location, sort, featured } = req.query;
  const query = { status: 'approved' };

  if (search) query.itemName = { $regex: search, $options: 'i' };
  if (category && category !== 'all') query.category = category;
  if (location && location !== 'all') query.location = { $regex: location, $options: 'i' };

  let sortOption = { createdAt: -1 };
  if (sort === 'price_asc') sortOption = { price: 1 };
  if (sort === 'price_desc') sortOption = { price: -1 };

  const items = await menuItemsCollection.find(query).sort(sortOption).toArray();

  const enrichedItems = await Promise.all(
    items.map(async (item) => {
      const vendorObjectId = toObjectId(item.vendorId);
      const vendor = vendorObjectId
        ? await usersCollection.findOne({ _id: vendorObjectId })
        : null;
      return {
        ...item,
        vendorName: vendor?.businessName || vendor?.name || 'PizzaHub Vendor',
        isPremiumVendor: vendor?.subscriptionPlan === 'premium',
      };
    })
  );

  if (!sort || featured === 'true') {
    enrichedItems.sort((a, b) => Number(Boolean(b.isPremiumVendor)) - Number(Boolean(a.isPremiumVendor)));
  }

  if (featured === 'true') return res.send(enrichedItems.slice(0, 6));
  res.send(enrichedItems);
});

app.get('/menu/:id', verifyToken, verifyActiveUser, async (req, res) => {
  const itemObjectId = toObjectId(req.params.id);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const item = await menuItemsCollection.findOne({ _id: itemObjectId });
  if (!item) return res.status(404).send({ message: 'Menu item not found' });

  const vendorObjectId = toObjectId(item.vendorId);
  const vendor = vendorObjectId
    ? await usersCollection.findOne({ _id: vendorObjectId })
    : null;

  res.send({
    ...item,
    vendorName: vendor?.businessName || vendor?.name,
    vendorEmail: vendor?.email,
    isPremiumVendor: vendor?.subscriptionPlan === 'premium',
  });
});

// VENDOR ROUTES
app.post('/vendor/menu', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const vendor = req.dbUser;
  if (vendor.subscriptionPlan === 'free') {
    const count = await menuItemsCollection.countDocuments({
      vendorId: vendor._id,
      status: { $in: ['pending', 'approved'] },
    });
    if (count >= 3) {
      return res.status(403).send({
        message: 'Free plan allows max 3 active/pending items. Upgrade to Premium!',
      });
    }
  }

  const { itemName, category, description, price, location, images } = req.body;
  const newItem = {
    vendorId: vendor._id,
    itemName,
    category,
    description,
    price: parseFloat(price),
    location,
    images,
    status: 'pending',
    createdAt: new Date(),
  };

  const result = await menuItemsCollection.insertOne(newItem);
  res.send(result);
});

app.get('/vendor/menu', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const items = await menuItemsCollection
    .find({ vendorId: req.dbUser._id })
    .sort({ createdAt: -1 })
    .toArray();
  res.send(items);
});

app.patch('/vendor/menu/:id', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const itemObjectId = toObjectId(req.params.id);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const item = await menuItemsCollection.findOne({ _id: itemObjectId });
  if (!item) return res.status(404).send({ message: 'Item not found' });
  if (item.vendorId.toString() !== req.dbUser._id.toString()) {
    return res.status(403).send({ message: 'Forbidden' });
  }

  const { itemName, category, description, price, location, images, status } = req.body;
  const updateFields = {};
  if (itemName) updateFields.itemName = itemName;
  if (category) updateFields.category = category;
  if (description) updateFields.description = description;
  if (price !== undefined) updateFields.price = parseFloat(price);
  if (location) updateFields.location = location;
  if (images) updateFields.images = images;
  if (status && ['approved', 'inactive'].includes(status)) updateFields.status = status;

  const result = await menuItemsCollection.updateOne(
    { _id: itemObjectId },
    { $set: updateFields }
  );
  res.send(result);
});

app.delete('/vendor/menu/:id', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const itemObjectId = toObjectId(req.params.id);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const item = await menuItemsCollection.findOne({ _id: itemObjectId });
  if (!item) return res.status(404).send({ message: 'Item not found' });
  if (item.vendorId.toString() !== req.dbUser._id.toString()) {
    return res.status(403).send({ message: 'Forbidden' });
  }

  const result = await menuItemsCollection.deleteOne({ _id: itemObjectId });
  res.send(result);
});

app.get('/vendor/orders', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const orders = await ordersCollection
    .find({ vendorId: req.dbUser._id })
    .sort({ createdAt: -1 })
    .toArray();

  const enrichedOrders = await Promise.all(
    orders.map(async (order) => {
      const itemId = toObjectId(order.itemId);
      const customerId = toObjectId(order.customerId);
      const item = itemId ? await menuItemsCollection.findOne({ _id: itemId }) : null;
      const customer = customerId ? await usersCollection.findOne({ _id: customerId }) : null;
      return {
        ...order,
        itemName: item?.itemName,
        itemPrice: item?.price,
        customerName: customer?.name,
        customerEmail: customer?.email,
      };
    })
  );
  res.send(enrichedOrders);
});

app.patch('/vendor/orders/:id', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const orderObjectId = toObjectId(req.params.id);
  if (!orderObjectId) return res.status(400).send({ message: 'Invalid Order ID' });

  const { status } = req.body;
  if (!['accepted', 'rejected'].includes(status)) {
    return res.status(400).send({ message: 'Invalid status' });
  }

  const order = await ordersCollection.findOne({ _id: orderObjectId });
  if (!order) return res.status(404).send({ message: 'Order not found' });
  if (order.vendorId.toString() !== req.dbUser._id.toString()) {
    return res.status(403).send({ message: 'Forbidden' });
  }
  if (order.status !== 'pending') {
    return res.status(400).send({ message: 'Only pending orders can be updated' });
  }

  const result = await ordersCollection.updateOne(
    { _id: orderObjectId },
    { $set: { status } }
  );
  res.send(result);
});

app.post('/create-checkout-session', verifyToken, verifyActiveUser, verifyVendor, async (req, res) => {
  const vendor = req.dbUser;
  const session = await stripe.checkout.sessions.create({
    payment_method_types: ['card'],
    mode: 'payment',
    customer_email: vendor.email,
    metadata: { vendorId: vendor._id.toString() },
    line_items: [
      {
        price_data: {
          currency: 'usd',
          product_data: {
            name: 'PizzaHub Vendor Premium Subscription',
            description: 'Unlimited menu items, Premium badge & Featured placement',
          },
          unit_amount: 1999,
        },
        quantity: 1,
      },
    ],
    success_url: `${clientUrl}/dashboard/payment-success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${clientUrl}/dashboard/payment-cancel`,
  });

  res.send({ url: session.url });
});

// CUSTOMER ROUTES
app.post('/orders', verifyToken, verifyActiveUser, verifyCustomer, async (req, res) => {
  const { itemId, deliveryDate, deliveryAddress, message } = req.body;
  const itemObjectId = toObjectId(itemId);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const customerId = req.dbUser._id;
  const item = await menuItemsCollection.findOne({ _id: itemObjectId });
  if (!item || item.status !== 'approved') {
    return res.status(400).send({ message: 'Item is not available for order' });
  }

  if (item.vendorId.toString() === customerId.toString()) {
    return res.status(403).send({ message: 'You cannot order your own item' });
  }

  const duplicate = await ordersCollection.findOne({
    customerId,
    itemId: itemObjectId,
    deliveryDate,
    status: { $in: ['pending', 'accepted'] },
  });

  if (duplicate) {
    return res.status(400).send({
      message: 'You already have an active order for this pizza on this date!',
    });
  }

  const newOrder = {
    itemId: itemObjectId,
    vendorId: item.vendorId,
    customerId,
    deliveryDate,
    deliveryAddress,
    message: message || '',
    status: 'pending',
    createdAt: new Date(),
  };

  const result = await ordersCollection.insertOne(newOrder);
  res.send(result);
});

app.get('/customer/orders', verifyToken, verifyActiveUser, verifyCustomer, async (req, res) => {
  const orders = await ordersCollection
    .find({ customerId: req.dbUser._id })
    .sort({ createdAt: -1 })
    .toArray();

  const enrichedOrders = await Promise.all(
    orders.map(async (order) => {
      const itemId = toObjectId(order.itemId);
      const vendorId = toObjectId(order.vendorId);
      const item = itemId ? await menuItemsCollection.findOne({ _id: itemId }) : null;
      const vendor = vendorId ? await usersCollection.findOne({ _id: vendorId }) : null;
      return {
        ...order,
        itemName: item?.itemName,
        itemImage: item?.images?.[0] || '',
        itemPrice: item?.price,
        vendorName: vendor?.businessName || vendor?.name,
      };
    })
  );
  res.send(enrichedOrders);
});

app.patch('/customer/orders/:id/cancel', verifyToken, verifyActiveUser, verifyCustomer, async (req, res) => {
  const orderObjectId = toObjectId(req.params.id);
  if (!orderObjectId) return res.status(400).send({ message: 'Invalid Order ID' });

  const order = await ordersCollection.findOne({ _id: orderObjectId });
  if (!order) return res.status(404).send({ message: 'Order not found' });
  if (order.customerId.toString() !== req.dbUser._id.toString()) {
    return res.status(403).send({ message: 'Forbidden' });
  }
  if (order.status !== 'pending') {
    return res.status(400).send({ message: 'Only pending orders can be cancelled' });
  }

  const result = await ordersCollection.updateOne(
    { _id: orderObjectId },
    { $set: { status: 'cancelled' } }
  );
  res.send(result);
});

// ADMIN ROUTES
app.get('/admin/stats', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const totalUsers = await usersCollection.countDocuments();
  const totalVendors = await usersCollection.countDocuments({ role: 'vendor' });
  const totalCustomers = await usersCollection.countDocuments({ role: 'customer' });
  const totalMenuItems = await menuItemsCollection.countDocuments();
  const pendingMenuItems = await menuItemsCollection.countDocuments({ status: 'pending' });
  const totalTransactions = await transactionsCollection.countDocuments();

  res.send({
    totalUsers,
    totalVendors,
    totalCustomers,
    totalMenuItems,
    pendingMenuItems,
    totalTransactions,
  });
});

app.get('/admin/users', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const { search, role } = req.query;
  const query = {};
  if (search) {
    query.$or = [
      { name: { $regex: search, $options: 'i' } },
      { email: { $regex: search, $options: 'i' } },
    ];
  }
  if (role && role !== 'all') query.role = role;

  const users = await usersCollection.find(query).sort({ createdAt: -1 }).toArray();
  res.send(users);
});

app.patch('/admin/users/:id/block', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const userObjectId = toObjectId(req.params.id);
  if (!userObjectId) return res.status(400).send({ message: 'Invalid User ID' });

  const { isBlocked } = req.body;
  const result = await usersCollection.updateOne(
    { _id: userObjectId },
    { $set: { isBlocked: Boolean(isBlocked) } }
  );
  res.send(result);
});

app.get('/admin/menu', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const items = await menuItemsCollection.find().sort({ createdAt: -1 }).toArray();
  const enriched = await Promise.all(
    items.map(async (item) => {
      const vendorObjectId = toObjectId(item.vendorId);
      const vendor = vendorObjectId
        ? await usersCollection.findOne({ _id: vendorObjectId })
        : null;
      return { ...item, vendorName: vendor?.businessName || vendor?.name };
    })
  );
  res.send(enriched);
});

app.patch('/admin/menu/:id/status', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const itemObjectId = toObjectId(req.params.id);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const { status } = req.body;
  const result = await menuItemsCollection.updateOne(
    { _id: itemObjectId },
    { $set: { status } }
  );
  res.send(result);
});

app.delete('/admin/menu/:id', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const itemObjectId = toObjectId(req.params.id);
  if (!itemObjectId) return res.status(400).send({ message: 'Invalid Item ID' });

  const result = await menuItemsCollection.deleteOne({ _id: itemObjectId });
  res.send(result);
});

app.get('/admin/transactions', verifyToken, verifyActiveUser, verifyAdmin, async (req, res) => {
  const txs = await transactionsCollection.find().sort({ createdAt: -1 }).toArray();
  const enriched = await Promise.all(
    txs.map(async (tx) => {
      const vendorObjectId = toObjectId(tx.vendorId);
      const vendor = vendorObjectId
        ? await usersCollection.findOne({ _id: vendorObjectId })
        : null;
      return { ...tx, vendorName: vendor?.businessName || vendor?.name, vendorEmail: vendor?.email };
    })
  );
  res.send(enriched);
});

app.get('/', (req, res) => {
  res.send('PizzaHub Server is running smoothly!');
});

app.listen(port, () => {
  console.log(`PizzaHub server running on port ${port}`);
});