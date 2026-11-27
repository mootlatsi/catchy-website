
const express = require("express");
const fs = require("fs");
const path = require("path");

/*
  CATCHY CUSTOMER ORDERS MODULE

  This module is designed to be connected to the existing
  customer authentication system and orders database later.

  It does not change server.js or create orders by itself.
*/

function createCustomerOrdersRouter(options = {}) {
  const router = express.Router();

  const ordersFile = options.ordersFile ||
    path.join(__dirname, "data", "orders.json");

  const requireCustomer = options.requireCustomer;
  const getCustomerId = options.getCustomerId;

  if (typeof requireCustomer !== "function") {
    throw new Error("Customer authentication middleware is required.");
  }

  if (typeof getCustomerId !== "function") {
    throw new Error("Customer ID resolver is required.");
  }

  function readOrders() {
    if (!fs.existsSync(ordersFile)) {
      return [];
    }

    const contents = fs.readFileSync(ordersFile, "utf8");

    if (!contents.trim()) {
      return [];
    }

    const parsed = JSON.parse(contents);

    if (Array.isArray(parsed)) {
      return parsed;
    }

    if (parsed && Array.isArray(parsed.orders)) {
      return parsed.orders;
    }

    return [];
  }

  function safeOrder(order) {
    return {
      id: order.id || order._id || null,
      orderNumber: order.orderNumber || null,
      status: order.status || "Pending",
      total: Number(order.total || 0),
      createdAt: order.createdAt || order.date || null,
      deliveryType: order.deliveryType ||
        order.collectionType || null,
      paymentStatus: order.paymentStatus || "Pending",
      items: Array.isArray(order.items)
        ? order.items.map(item => ({
            name: item.name || "Food item",
            quantity: Number(item.quantity || 1),
            price: Number(item.price || 0)
          }))
        : []
    };
  }

  function belongsToCustomer(order, customerId) {
    const linkedId =
      order.customerId ||
      order.customer?.id ||
      order.userId;

    return linkedId != null &&
      String(linkedId) === String(customerId);
  }

  // GET: List the signed-in customer's orders.
  router.get("/", requireCustomer, (req, res) => {
    try {
      const customerId = getCustomerId(req);

      if (!customerId) {
        return res.status(401).json({
          error: "Customer account could not be identified."
        });
      }

      const orders = readOrders()
        .filter(order => belongsToCustomer(order, customerId))
        .sort((a, b) =>
          new Date(b.createdAt || b.date || 0) -
          new Date(a.createdAt || a.date || 0)
        )
        .map(safeOrder);

      return res.json({ orders });

    } catch (error) {
      console.error("Customer order history error:", error);

      return res.status(500).json({
        error: "Unable to load your orders."
      });
    }
  });

  // GET: View one order belonging to the signed-in customer.
  router.get("/:orderId", requireCustomer, (req, res) => {
    try {
      const customerId = getCustomerId(req);

      if (!customerId) {
        return res.status(401).json({
          error: "Customer account could not be identified."
        });
      }

      const orders = readOrders();

      const order = orders.find(item => {
        const matchesId =
          String(item.id || item._id || "") === req.params.orderId ||
          String(item.orderNumber || "") === req.params.orderId;

        return matchesId && belongsToCustomer(item, customerId);
      });

      if (!order) {
        return res.status(404).json({
          error: "Order not found."
        });
      }

      return res.json({
        order: safeOrder(order)
      });

    } catch (error) {
      console.error("Customer order tracking error:", error);

      return res.status(500).json({
        error: "Unable to load this order."
      });
    }
  });

  return router;
}

module.exports = createCustomerOrdersRouter;
