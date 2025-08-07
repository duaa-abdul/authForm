import jwt from "jsonwebtoken";
import User from "../models/User.js";

export const middlewareToProtect = async (req, res, next) => {
  try {

    const token = req.headers.authorization.split(" ")[1];
    if (!token) {
      res.status(401).json({ success: false, message: "Token not provided!" })
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(decoded.id).select("-password");
    next();
  }

  catch (error) {
    res.status(401).json({ success: false, message: "Invalid / Expired token!" })
  }
}

export const verifyToken = (req, res, next) => {
  try {
    // Token should be in header: Authorization: Bearer <token>
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Access Denied: No token provided" });
    }

    const token = authHeader.split(" ")[1]; // Get token part after "Bearer"
    const decoded = jwt.verify(token, process.env.JWT_SECRET); // Verify token

    req.user = decoded; // Store decoded user info in request
    next(); // Continue to next middleware or route
  } catch (error) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};

export const authorize = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.status(403).json({
        success: false,
        message: `Access denied. Only ${role}s are allowed.`
      });
    }
    next();
  };
};



/////// index.js ------- base
////// models ---- user
////// controller ---- user (sign up, sign in);
//////  models ---- user --- use midlleware to hash password
//////  utils ---- jwt --- use(sign up, sign in)
////// routes ------ auth routes
////// index.js ------ connect routes
/////  middlewares ---- authMiddleware ---- protectRoutect