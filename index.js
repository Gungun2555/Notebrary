import express from "express";
import bodyParser from "body-parser";
import axios from "axios";
import pg, { Result } from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import GoogleStrategy from "passport-google-oauth2";
import session from "express-session";
import env from "dotenv";

const port = 3000;
const app = express();
let books = [];
let currentUserId;
let user_name;
const saltRounds = 10;
env.config();

// database setup
const db = new pg.Client({
  user: process.env.PG_USER,
  database: process.env.PG_DATABASE,
  password: process.env.PG_PASSWORD,
  host: process.env.PG_HOST,
  port: process.env.PG_PORT,
});

db.connect();

app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: {
      maxAge: 1000 * 60 * 60 * 24,
    },
  })
);

app.use(passport.initialize());
app.use(passport.session());

async function bookread() {
  const res = await db.query("select * from book_collection");
  books = [];
  res.rows.forEach((i) => {
    books.push(i);
  });
  return books;
}
app.use((req, res, next) => {
  res.locals.currentUser = req.user;
  res.locals.name =
    req.session.name || (req.user ? req.user.email.split("@")[0] : "Guest");
  next();
});

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/secrets", async (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }

  const sortBy = req.query.sort;
  const displayName = req.user.displayName || req.user.email.split("@")[0];
  // const displayName = req.user.displayName || user_name;

  const validSorts = {
    title: "title",
    newly: "getdate",
    rating: "rating",
  };

  let query = "SELECT * FROM book_collection WHERE user_id = $1";
  const params = [req.user.id];

  if (sortBy && validSorts[sortBy]) {
    const direction = sortBy === "title" ? "ASC" : "DESC";
    query += ` ORDER BY ${validSorts[sortBy]} ${direction}`;
  }

  try {
    const result = await db.query(query, params);
    res.render("secrets.ejs", {
      books: result.rows,
      selectedSort: sortBy,
      name: displayName,
    });
  } catch (err) {
    console.error("DB Error:", err);
    res.status(500).send("Internal Server Error");
  }
});

app.get("/add", (req, res) => {
  if (!req.isAuthenticated()) {
    return res.redirect("/login");
  }
  res.render("new.ejs");
});

app.get(
  "/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"],
  })
);

app.get(
  "/auth/google/secrets",
  passport.authenticate("google", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
  })
);

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
  })
);

// register route
app.post("/register", async (req, res) => {
  const username = req.body.username;
  const password = req.body.password;
  try {
    const result = await db.query("SELECT * FROM users WHERE email = $1", [
      username,
    ]);

    if (result.rows.length > 0) {
      res.send("user already exits try log in");
      currentUserId = result.rows[0].id;
    } else {
      //password hashing
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.log("error in hashing the password", err);
        } else {
          const result = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *;",
            [username, hash]
          );
          const user = result.rows[0];
          req.login(user, (err) => {
            console.log(err);
            res.redirect("/secrets");
          });
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

passport.use(
  "local",
  new Strategy(async function verify(username, password, cb) {
    try {
      const result = await db.query("SELECT*FROM users WHERE email =$1 ;", [
        username,
      ]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        currentUserId = user.id;
        const storedHashPassword = user.password;
        bcrypt.compare(password, storedHashPassword, (err, result) => {
          if (err) {
            console.log(err, "error in comparing the password");
          } else {
            if (result) {
              return cb(null, user);
            } else {
              return cb(null, false);
            }
          }
        });
      } else {
        return cb(null, false, { message: "User not found" });
      }
    } catch (err) {
      console.log(err);
    }
  })
);

passport.use(
  "google",
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: "http://localhost:3000/auth/google/secrets",
      userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
    },
    async (accessToken, refreshToken, profile, cb) => {
      try {
        console.log(profile);
        const result = await db.query("SELECT * FROM users WHERE email = $1", [
          profile.email,
        ]);
        user_name = profile.displayName;

        if (result.rows.length === 0) {
          const newUser = await db.query(
            "INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *",
            [profile.email, null]
          );
          currentUserId = newUser.rows[0].id;
          return cb(null, newUser.rows[0]);
        } else {
          currentUserId = result.rows[0].id;
          return cb(null, result.rows[0]);
        }
      } catch (err) {
        return cb(err);
      }
    }
  )
);
app.post("/edit", (req, res) => {
  const id = req.body.updatedBookId;
  const notes = req.body.updatedBookNotes;
  const rating = req.body.updatedBookRating;
  db.query(
    "UPDATE  book_collection SET notes = ($1),rating = ($2) WHERE id =($3);",
    [notes, rating, id]
  );
  res.redirect("/secrets");
});

app.post("/new", (req, res) => {
  if (!req.isAuthenticated()) {
    return res.status(401).send("Unauthorized: Please log in first.");
  }

  const userId = req.user.id;
  const isbn = req.body.isbn;
  const notes = req.body.notes;
  const title = req.body.title;
  const rating = parseInt(req.body.rating);
  const date = new Date().toISOString().split("T")[0];
  db.query(
    "INSERT INTO book_collection (user_id,isbn,notes,title,getdate,rating) VALUES ($1,$2,$3,$4,$5,$6)",
    [userId, isbn, notes, title, date, rating]
  );
  res.redirect("/secrets");
});

app.post("/delete", (req, res) => {
  const id = req.body.id;
  db.query("delete from book_collection where id =($1)", [id]);
  res.redirect("/secrets");
});

passport.serializeUser((user, cb) => {
  cb(null, user);
});
passport.deserializeUser((user, cb) => {
  cb(null, user);
});
app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});
