-- USERS TABLE
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
    password TEXT -- can be NULL for Google OAuth users
);

-- BOOK COLLECTION TABLE
CREATE TABLE book_collection (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    isbn TEXT NOT NULL,
    title TEXT NOT NULL,
    notes TEXT,
    getdate DATE DEFAULT CURRENT_DATE,
    rating INTEGER CHECK (rating BETWEEN 1 AND 10),
    
    -- Prevent a user from adding the same book (based on ISBN) multiple times
    CONSTRAINT unique_user_isbn UNIQUE (user_id, isbn)
);
