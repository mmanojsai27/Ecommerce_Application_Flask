
from database.connection import DatabaseConnection
from hmac import compare_digest
from decimal import Decimal
from mysql.connector import IntegrityError, errorcode


class AuthQueries:

    @staticmethod
    def insertUserRecord(name, email, phone, password_hash):
        with DatabaseConnection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO users (
                        USERNAME, EMAIL, PHONE,
                        HASHPASSWORD, ROLE, IS_VERIFIED
                    )
                    VALUES (%s, %s, %s, %s, 'USER', FALSE)
                    """,
                    (name, email, phone, password_hash)
                )

                user_id = cursor.lastrowid

            connection.commit()
            return user_id

    @staticmethod
    def getUserData(email):
        with DatabaseConnection() as connection:
            with connection.cursor(
                dictionary=True,
                buffered=True
            ) as cursor:
                cursor.execute(
                    """
                    SELECT
                        USERID AS userid,
                        USERNAME AS username,
                        EMAIL AS email,
                        HASHPASSWORD AS hashpassword,
                        ROLE AS role,
                        IS_ACTIVE AS is_active,
                        IS_VERIFIED AS is_verified
                    FROM users
                    WHERE EMAIL = %s
                    """,
                    (email,)
                )

                return cursor.fetchone()

    @staticmethod
    def saveVerificationCode(user_id, code_hash):
        with DatabaseConnection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE users
                    SET
                        OTP_HASH = %s,
                        OTP_EXPIRES_AT = UTC_TIMESTAMP() +
                            INTERVAL 10 MINUTE,
                        OTP_ATTEMPTS = 0
                    WHERE USERID = %s
                    AND ROLE = 'USER'
                    AND IS_ACTIVE = TRUE
                    AND IS_VERIFIED = FALSE
                    AND (
                        OTP_EXPIRES_AT IS NULL
                        OR OTP_EXPIRES_AT <= UTC_TIMESTAMP() +
                            INTERVAL 9 MINUTE
                    )
                    """,
                    (code_hash, user_id)
                )

                saved = cursor.rowcount == 1
                connection.commit()
                return saved

    @staticmethod
    def verifyCode(user_id, code_hash):
        with DatabaseConnection() as connection:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute(
                    """
                    SELECT OTP_HASH AS otp_hash
                    FROM users
                    WHERE USERID = %s
                    AND ROLE = 'USER'
                    AND IS_ACTIVE = TRUE
                    AND IS_VERIFIED = FALSE
                    AND OTP_EXPIRES_AT > UTC_TIMESTAMP()
                    AND OTP_ATTEMPTS < 5
                    FOR UPDATE
                    """,
                    (user_id,)
                )

                pending_user = cursor.fetchone()

                if pending_user is None:
                    return False

                verified = compare_digest(
                    pending_user['otp_hash'],
                    code_hash
                )

                if verified:
                    cursor.execute(
                        """
                        UPDATE users
                        SET
                            IS_VERIFIED = TRUE,
                            OTP_HASH = NULL,
                            OTP_EXPIRES_AT = NULL,
                            OTP_ATTEMPTS = 0
                        WHERE USERID = %s
                        """,
                        (user_id,)
                    )
                else:
                    cursor.execute(
                        """
                        UPDATE users
                        SET OTP_ATTEMPTS = OTP_ATTEMPTS + 1
                        WHERE USERID = %s
                        """,
                        (user_id,)
                    )

            connection.commit()
            return verified


# -----------------------------------------
# ACTIVE PRODUCTS
# -----------------------------------------

def get_active_products(category="", search=""):

    query = """
        SELECT
            PRODUCTID AS id,
            PRODUCTNAME AS name,
            CATEGORY AS category,
            SALEPRICE AS price,
            COALESCE(QUANTITY, 0) AS quantity,
            STOREDPATH AS image_path
        FROM products
        WHERE IS_ACTIVE = TRUE
    """

    params = []

    if category:
        query += " AND TRIM(CATEGORY) = %s"
        params.append(category)

    if search:
        query += " AND LOCATE(LOWER(%s), LOWER(PRODUCTNAME)) > 0"
        params.append(search)

    query += " ORDER BY PRODUCTID DESC"

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(query, tuple(params))
            return cursor.fetchall()


# -----------------------------------------
# VIEW A PRODUCT
# -----------------------------------------

def get_product_by_id(product_id):

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """
                SELECT
                    PRODUCTID AS id,
                    PRODUCTNAME AS name,
                    DESCRIPTION AS description,
                    CATEGORY AS category,
                    SALEPRICE AS price,
                    COALESCE(QUANTITY, 0) AS quantity,
                    STOREDPATH AS image_path
                FROM products
                WHERE PRODUCTID = %s
                AND IS_ACTIVE = TRUE
                LIMIT 1
                """,
                (product_id,)
            )

            return cursor.fetchone()


# -----------------------------------------
# PRODUCT CATEGORIES
# -----------------------------------------

def get_product_categories():

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """
                SELECT NAME AS category
                FROM categories
                ORDER BY NAME
                """
            )

            return cursor.fetchall()


# -----------------------------------------
# CREATE PENDING ORDER
# -----------------------------------------

def create_pending_order(user_id, cart, checkout_key):

    """Create pending orders."""

    with DatabaseConnection() as connection:

        connection.start_transaction()

        try:
            with connection.cursor(
                dictionary=True,
                buffered=True
            ) as cursor:

                try:
                    cursor.execute(
                        """
                        INSERT INTO orders (
                            USERID, STATUS, CHECKOUT_KEY
                        )
                        VALUES (%s, 'PENDING', %s)
                        """,
                        (user_id, checkout_key)
                    )

                except IntegrityError as error:

                    if error.errno != errorcode.ER_DUP_ENTRY:
                        raise

                    connection.rollback()

                    cursor.execute(
                        """
                        SELECT ORDERID
                        FROM orders
                        WHERE CHECKOUT_KEY = %s
                        AND USERID = %s
                        """,
                        (checkout_key, user_id)
                    )

                    existing_order = cursor.fetchone()

                    if existing_order is None:
                        raise

                    return existing_order['ORDERID']

                order_id = cursor.lastrowid

                # Process cart products
                for product_key, quantity in cart.items():

                    product_id = int(product_key)

                    cursor.execute(
                        """
                        SELECT
                            PRODUCTNAME,
                            SALEPRICE,
                            QUANTITY
                        FROM products
                        WHERE PRODUCTID = %s
                        AND IS_ACTIVE = TRUE
                        """,
                        (product_id,)
                    )

                    product = cursor.fetchone()

                    if product is None or product['SALEPRICE'] is None:
                        raise ValueError(
                            "A product in your cart is no longer available."
                        )

                    if not 1 <= quantity <= (product['QUANTITY'] or 0):
                        raise ValueError(
                            f"Check available quantity for "
                            f"{product['PRODUCTNAME']}."
                        )

                    price = Decimal(
                        str(product['SALEPRICE'])
                    ).quantize(Decimal('0.01'))

                    if price <= 0:
                        raise ValueError(
                            f"Invalid price for {product['PRODUCTNAME']}."
                        )

                    cursor.execute(
                        """
                        INSERT INTO order_details (
                            ORDERID,
                            PRODUCTID,
                            QUANTITY,
                            PRICE
                        )
                        VALUES (%s, %s, %s, %s)
                        """,
                        (order_id, product_id, quantity, price)
                    )

            connection.commit()
            return order_id

        except Exception:
            connection.rollback()
            raise


# -----------------------------------------
# GET CUSTOMER SINGLE ORDER
# -----------------------------------------

def get_customer_order(order_id, user_id):

    with DatabaseConnection() as connection:
        with connection.cursor(
            dictionary=True,
            buffered=True
        ) as cursor:

            cursor.execute(
                """
                SELECT
                    o.ORDERID AS id,
                    o.STATUS AS status,
                    o.RAZORPAY_PAYMENT_ID AS payment_id,
                    SUM(d.SUBTOTAL) AS total
                FROM orders o
                JOIN order_details d
                    ON d.ORDERID = o.ORDERID
                WHERE o.ORDERID = %s
                AND o.USERID = %s
                GROUP BY
                    o.ORDERID,
                    o.STATUS,
                    o.RAZORPAY_PAYMENT_ID
                """,
                (order_id, user_id)
            )

            return cursor.fetchone()


# -----------------------------------------
# GET CUSTOMER ORDER HISTORY
# -----------------------------------------

def get_customer_orders(user_id):

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:

            cursor.execute(
                """
                SELECT
                    o.ORDERID AS id,
                    o.STATUS AS status,
                    o.CREATED_AT AS created_at,
                    o.RAZORPAY_PAYMENT_ID AS payment_id,
                    COALESCE(
                        o.PAYMENT_AMOUNT_PAISE / 100,
                        SUM(d.SUBTOTAL)
                    ) AS total,
                    COUNT(d.ORDERID) AS item_count
                FROM orders AS o
                LEFT JOIN order_details AS d
                    ON d.ORDERID = o.ORDERID
                WHERE o.USERID = %s
                GROUP BY
                    o.ORDERID,
                    o.STATUS,
                    o.CREATED_AT,
                    o.RAZORPAY_PAYMENT_ID,
                    o.PAYMENT_AMOUNT_PAISE
                ORDER BY o.ORDERID DESC
                """,
                (user_id,)
            )

            return cursor.fetchall()


# -----------------------------------------
# INVOICE RELATED
# -----------------------------------------

def get_order_invoice_items(order_id, user_id):

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:

            cursor.execute(
                """
                SELECT
                    p.PRODUCTNAME AS name,
                    d.QUANTITY AS quantity,
                    d.PRICE AS price,
                    d.SUBTOTAL AS subtotal
                FROM order_details AS d
                JOIN products AS p
                    ON p.PRODUCTID = d.PRODUCTID
                JOIN orders AS o
                    ON o.ORDERID = d.ORDERID
                WHERE o.ORDERID = %s
                AND o.USERID = %s
                AND o.RAZORPAY_PAYMENT_ID IS NOT NULL
                """,
                (order_id, user_id)
            )

            return cursor.fetchall()
