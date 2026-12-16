from hashlib import sha256

from mysql.connector import errorcode
from pathlib import Path
import re
import smtplib
from dotenv import load_dotenv
from database import createTables, AuthQueries
from flask import Flask, abort
from flask import Flask, render_template, url_for, session, redirect, request, flash, send_file
from werkzeug.utils import secure_filename
import os
import sys
import bcrypt
from mysql.connector import Error,errorcode
from utils import send_verification_email,generate_otp, otp_hash
from database.utilsDB import get_active_products,get_product_by_id,get_product_categories,create_pending_order,get_customer_order
import secrets
from decimal import Decimal
from payment import checkout
from database.utilsDB import get_customer_orders,get_order_invoice_items
load_dotenv(Path(__file__).with_name(".env"))
from admin import admin
app = Flask(__name__)
app.register_blueprint(checkout)
app.register_blueprint(admin)
app.secret_key = os.getenv("OTP_SECRET")        
if not app.secret_key:
    raise RuntimeError("Set SCCRET_KEY in .env before " \
                       "starting the app.")
#"Lax" ---> This config will restrict the brower sends 
#your session cookie on cross-site requests
app.config['SESSION_COOKIE_SAMESITE'] = "Lax"
(Path(app.static_folder) / "images" / "products").mkdir(parents=True, exist_ok=True)

@app.route('/')
def home():
    return render_template('home.html')

def send_registration_code(user_id,email):
    otp=generate_otp()
    try:
        saved = AuthQueries.saveVerificationCode(user_id,otp_hash(user_id,otp))

    except Error:
        app.logger.exception("Could not save Registration OTP")
        flash("Could not save the code in MYSQL." \
        "Check the Flask terminal")
        return
    if not saved:
        flash("Use your latest code or wait for sometime before requesting a new code.")
        return
    try:
        send_verification_email(email,otp)
    except smtplib.SMTPAuthenticationError:
        app.logger.exception("Gmail Rejected the SMTP login")
        flash("Gmail rejected the SMTP login. Check the App password")
    except (KeyError,RuntimeError,ValueError):
        app.logger.exception("Invalid Email Configuration")
        flash("Check the SMPT Settings in .env file and be careful","Danger")
    except OSError:
        app.logger.exception("Could not send registration OTP")
        flash("Email delivery failed")
    else:
        flash("We mailed you a six-digit verification code.","success")

@app.route('/register', methods = ['GET','POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')
    name = request.form.get("name","").strip()
    email = request.form.get("email","").strip().lower()
    phone = request.form.get("phone","").strip()
    password=request.form.get("password","")
    confirm_password = request.form.get("confirm_password","")
    if not name or len(name) > 50 or len(phone) >20:
        flash("Enter a name upto 50characters and a phone"
        "number up to 20characters","danger")
        return redirect(url_for('register'))
    #regex match -->basic structure of an email
    #[^\s@] --> one or more characters excluding whitespace and @
    if len(email) > 50 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):
        flash("Enter a valid email address","danger")
        return redirect(url_for('register'))
    if password!=confirm_password:
        flash("Passwords dont match","danger")
        return redirect(url_for('register'))
    password_hash = bcrypt.hashpw(password.encode("utf-8"),
                                  bcrypt.gensalt()).decode("ascii")
    try:
        user_id=AuthQueries.insertUserRecord(
            name,email,phone or None,password_hash
        )
    except Error as error:
        if error.errno == errorcode.ER_DUP_ENTRY:
            flash("Email is already registered.Log in to continue","info")
            return redirect(url_for("login"))
        app.logger.exception("Couldnot create a user")
        flash("Registration failed.Please try again","danger")
        return redirect(url_for("register"))
    session.clear()
    session['pending_verification'] = {"id":user_id,"email":email}
    send_registration_code(user_id,email)
    return redirect(url_for("verify"))

@app.route('/verify',methods=["GET","POST"])
def verify():
    pending = session.get("pending_verification")
    if not pending:
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("verify.html",
                               email=pending["email"])
    code = request.form.get("otp","").strip()
    if not re.fullmatch(r"[0-9]{6}",code):
        flash("Enter the Six-digit code from your email","danger")
        return redirect(url_for("verify"))
    user_id = pending["id"]
    try:
        verified = AuthQueries.verifyCode(user_id,otp_hash(user_id,code))

    except Error:
        app.logger.exception("Could not verify the code")
        flash("Verification failed.Please try again","danger")
        return redirect(url_for("verify"))
    if not verified:
        flash("The Code is incorrect or expired. Request a new code","danger")
        return redirect(url_for("verify"))
    session.pop("pending_verification",None)
    flash("Email verified.You can now login","success")
    return redirect(url_for("login"))

@app.post("/verify/resend")
def resend_verification():
    pending = session.get("pending_verification")
    if not pending:
        return redirect(url_for("login"))
    send_registration_code(pending["id"],pending["email"])
    return redirect(url_for("verify"))


@app.route('/login', methods = ['GET','POST'])
def login():
    if request.method == "GET":
        return render_template('login.html')
    email = request.form.get("email","").strip().lower()
    password = request.form.get("password","").encode("utf-8")
    try:
        user = AuthQueries.getUserData(email)
    except Error:
        app.logger.exception("Couldnot lokup user")
        flash("Login is temporarily unavailable","danger")
        return redirect(url_for("login"))
    if not user or not password or len(password) > 72 or not bcrypt.checkpw(
        password,user["hashpassword"].encode("ascii")):
        flash("Incorrect email or password","danger")
        return redirect(url_for("login"))
    if not user["is_active"]:
        flash("This account is inactive","danger")
        return redirect(url_for("login"))
    role=user['role'].upper()
    session.clear()
    if not user["is_verified"]:
        if role == "USER":
            session["pending_verification"] = {
                "id":user['userid'],
                "email":user["email"]
            }
            send_registration_code(user["userid"],user["email"])
            return redirect(url_for("verify"))
        flash("This accoount requires setup","danger")
        return redirect(url_for("verify"))
    session["id"] = user["userid"]
    session["name"] = user["username"]
    session["email"] = user["email"]
    session["role"] = role
    if role == "ADMIN":
        return redirect(url_for("admin.dashboard"))
    return redirect(url_for("products"))

@app.route("/products")
def products():
    selected_category = request.args.get("category","").strip()
    search=request.args.get("q","").strip()
    try:
        catalog = get_active_products(category=selected_category, search=search)
        categories = get_product_categories()
        search=search
    except Error:
        app.logger.exception("Could not fetch products")
        return render_template("user/products.html",products=[],categories=[],
                               selected_category=selected_category,search=search,
                               catalog_unavailable=True,),503
    return render_template(
        "user/products.html",
        products=catalog,
        categories=categories,
        selected_category=selected_category,
        search=search
    )

@app.route("/products/<int:product_id>")
def product_details(product_id):
    try:
        product = get_product_by_id(product_id)
    except Error:
        app.logger.exception("Could not load products %s",
                             product_id)
        return "This Product is temporarily unavailable.",503
    if product is None:
        os.abort(404)
    if session.get("id") and "cart_token" not in session:
        session["cart_token"] = secrets.token_urlsafe(32)

    cart = session.get("cart", {})
    cart_quantity = cart.get(str(product_id), 0)
    remaining_to_add = max(0, product["quantity"] - 
                           cart_quantity)
    return render_template(
        "user/product_details.html",
        product=product,
        cart_token=session.get("cart_token"),
        cart_quantity=cart_quantity,
        remaining_to_add=remaining_to_add,
    )

import secrets
#Add to Cart,View Cart..
@app.post("/cart/add/<int:product_id>")
def add_to_cart(product_id):
    if not session.get("id"):
        flash("Login to add products to your cart.", "info")
        return redirect(url_for('login'))
    expected_token = session.get("cart_token")
    submitted_token = request.form.get("cart_token", "")
    if not expected_token or not secrets.compare_digest(
        expected_token.encode("utf-8"),
        submitted_token.encode("utf-8")
    ):
        abort(400)

    try:
        product = get_product_by_id(product_id)
    except Error:
        app.logger.exception("Could not load the products %s for the cart", product_id)
        flash("Could not add the product.Please try again", "danger")
        return redirect(url_for("product_details", product_id=product_id))
    if product is None:
        abort(404)
    if product["price"] is None:
        flash("This product doesnot have a price yet", "warning")
        return redirect(url_for("product_details", product_id=product_id))
    
    cart = session.get("cart", {})

    product_key = str(product_id)
    quantity = cart.get(product_key, 0) + 1

    if quantity > product["quantity"]:
        flash("There is not enough stock to add another unit", "warning")
        return redirect(url_for("product_details", product_id=product_id))
    cart[product_key] = quantity

    session["cart"] = cart #Reassign the cart value telling Flask to storeinsession


    flash(f'{product["name"]} added to cart.', "success")
    return redirect(url_for("view_cart"))

@app.route('/cart/update/<int:product_id>',methods=['POST'])
def update_cart(product_id):
    if not session.get("id"):
        flash("Log in to add products to your cart.", "info")
        return redirect(url_for("login"))
    expected_token = session.get("cart_token")
    submitted_token = request.form.get("cart_token", "")
    if not expected_token or not secrets.compare_digest(
        expected_token.encode('utf-8'),
        submitted_token.encode('utf-8'),):
        abort(400)
    action = request.form.get("action")
    if action not in ("increase","decrease","remove"):
        abort(400)
    cart = session.get("cart",{})
    product_key = str(product_id)
    quantity = cart.get(product_key,0)
    if quantity == 0:
        flash("This product is not longer in your cart..","info")
        return redirect(url_for("view_cart"))

    if action == "increase":
        try:
            product = get_product_by_id(product_id)
        except Error:
            app.logger.exception("Could not check stock for product"
            "%s",product_id)
            flash("Couldnot update the quantity.Please try again",
                  "danger")
            return redirect(url_for("view_cart"))
        if product is None or product["price"] is None:
            flash("This product is Currently unavailable","warning")
            return redirect(url_for("view_cart"))
        new_quantity = quantity+1
        if new_quantity > product['quantity']:
            flash("There is not enough Stock","warning")
            return redirect(url_for("view_cart"))
        cart[product_key] = new_quantity
    elif action == "decrease" and quantity > 1:
        cart[product_key] = quantity-1
    else:
        cart.pop(product_key)
        flash("Item is removed from the cart","info")
    session['cart']=cart
    return redirect(url_for("view_cart"))

@app.get("/cart")
def view_cart():
    if not session.get("id"):
        flash("Log in to view your cart.", "info")
        return redirect(url_for("login"))
    if "cart_token" not in session:
        session["cart_token"] = secrets.token_urlsafe(32)
    cart = session.get("cart", {})
    items = []
    total = Decimal("0.00")
    try:
        for product_key, quantity in cart.items():
            product_id = int(product_key)
            product = get_product_by_id(product_id)
            item = {
                "id": product_id,
                "name": product["name"] if product else "Unavailable Product",
                "quantity": quantity,
                "available":False,
                "can_increase": False,
            }
            if (
                product is not None 
                and product["price"] is not None 
                and quantity <= product["quantity"]
            ):
                price = Decimal(str(product["price"])).quantize(Decimal("0.01"))
                subtotal = price * quantity
                total += subtotal
                item.update(available=True, 
                            can_increase=quantity < product["quantity"],
                            price=price, 
                            subtotal=subtotal,)
                items.append(item)
    except Error:
        app.logger.exception("Could not load products for the cart")
        return "Your cart is temporarily unavailable.", 503

    return render_template("user/cart.html", cart_token=session["cart_token"],
                            items=items, 
                            total=total)

@app.route('/orders', methods=['POST'])
def place_order():
    """For Placing an order from the cart."""
    user_id = session.get("id")
    if not user_id:
        return redirect(url_for("login"))
    cart = session.get("cart", {})
    if not cart:
        flash("Add a product before placing an order.", "info")
        return redirect(url_for("view_cart"))
    expected_token = session.get("cart_token")
    submitted_token = request.form.get("cart_token", "")
    if not expected_token or not secrets.compare_digest(
        expected_token.encode("utf-8"),
        submitted_token.encode("utf-8")
    ):
        abort(400)
    checkout_key = sha256(expected_token.encode("utf-8")).hexdigest()
    try:
        order_id = create_pending_order(user_id, cart, checkout_key)
    except ValueError as error:
        flash(str(error), "warning")
        return redirect(url_for("view_cart"))
    except Error:
        app.logger.exception("Could not create order for user %s", user_id)
        flash("Could not place the order. Please try again.", "danger")
        return redirect(url_for("view_cart"))
    session.pop("cart", None)
    session.pop("cart_token", None)
    return redirect(url_for("order_confirmation",
                            order_id=order_id))

#Route for orders with id 
@app.route('/orders/<int:order_id>/confirmation')
def order_confirmation(order_id):
    user_id = session.get("id")
    if not user_id:
        return redirect(url_for('login'))
    try:
        order = get_customer_order(order_id,user_id)
    except Error:
        app.logger.exception("Could not load order %s",
                             order_id)
        abort(503)
    if order is None:
        abort(404)
    if "payment_token" not in session:
        session["payment_token"] = secrets.token_urlsafe(32)
    return render_template("user/order_confirmation.html",
                           order=order,
                           payment_token=session["payment_token"])

#orders and invoice routes
@app.get("/orders")
def order_history():
    user_id = session.get("id")
    if not user_id:
        return redirect(url_for("login"))
    orders = get_customer_orders(user_id)
    return render_template("user/order_history.html",
                           orders=orders)

@app.get('/orders/<int:order_id>/invoice')
def order_invoice(order_id):
    user_id = session.get("id")
    if not user_id:
        return redirect(url_for("login"))
    order = get_customer_order(order_id,user_id)
    if not order or not order["payment_id"]:
        abort(404)
    items = get_order_invoice_items(order_id,user_id)
    if not items:
        abort(404)
    return render_template("user/invoice.html",
                           order=order,
                           items=items)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

if __name__ == "__main__":
    print(createTables())
    app.run(host="0.0.0.0",
            port=5002,
            debug=True)

# # create images folder
# if not os.path.exists('static/images'):
#     os.mkdir('static/images')

# # create static/images/products folder
# if not os.path.exists('static/images/products'):
#     os.mkdir('static/images/products')





# # ===============================================================
# #                       Authentication Routes
# # ===============================================================

# #home route
# @app.route('/')
# def home():
#     return render_template('home.html')

# # login route
# @app.route('/login', methods = ['GET','POST'])
# def login():
#     if request.method == 'GET':
#         return render_template('login.html')
#     if request.method == 'POST':
#         email = request.form.get('email')
#         password = request.form.get('password')
#         # check email exists or not
#         status, user = AuthQueries.getUserData(email=email)
#         print(user)
#         if status == False:
#             flash(user, 'err')
#             return redirect('/register')
        
#         #verify hashpassword
#         verify_password = bcrypt.checkpw(password=password.encode('utf-8'),
#                                 hashed_password=user['hashpassword'].encode('utf-8'))
    
#         if not verify_password:
#             flash('Password incorrect')
#             return redirect('/login')
#         session.clear()
#         session['id'] = user['userid']
#         session['name'] = user['username']
#         session['email'] = user['email']
#         session['role'] = user['role']
#         if session['role'] == 'admin':
#             return redirect('/admin/dashboard')
#         else:
#             return redirect('/products')
        




        
# # register route
# @app.route('/register', methods = ['GET','POST'])
# def register():
#     if request.method == 'GET':
#         return render_template('register.html')
#     if request.method == 'POST':
#         name = request.form.get('name')
#         email = request.form.get('email')
#         phone = request.form.get('phone')
#         password = request.form.get('password')
#         confirm_password = request.form.get('confirm_password')

#         # check password and confirm_password both same or not
#         if password != confirm_password:
#             print('Password missmatch', 'err')
#             return redirect('/register')

#         # check email exist or not
#         status, msg = AuthQueries.getUserData(email=email)
#         if status == True:
#             print('Email Already exists', 'err')
#             return redirect('/register')
#         # generate hashpassword
#         hash_password = bcrypt.hashpw(password=password.encode('utf-8'),
#                                       salt = bcrypt.gensalt(4))
        
#         # insert user data into users table
#         status,msg = AuthQueries.insertUserRecord(name=name,
#                                                   email=email,
#                                                   password=hash_password,
#                                                   phone=phone)
#         # redirect to login page
#         flash(msg, 'msg' if status else 'err')
#         return redirect('/login')


        





# # ===============================================================
# #                       User Routes
# # ===============================================================
# # products route
# @app.route('/products')
# def products():
#     if request.method == 'GET':
#         return render_template('user/products.html')


# # ===============================================================
# #                       Admin Routes
# # ===============================================================
# # admin dashboard route
# @app.route('/admin/dashboard')
# def admin_dashboard():
#     if request.method == 'GET':
#         return render_template('admin/dashboard.html')


# @app.route('/admin/products')
# def admin_products():
#     if request.method == 'GET':
#         return render_template('admin/products.html', total_pages = 5,
#                                page=3,
#                                total = 25,
#                                per_page= 7)

# @app.route('/admin/products/add-product', methods = ['GET','POST'])
# def admin_add_product():
#     if request.method == 'GET':
#         return render_template('admin/add_product.html')
#     if request.method == 'POST':
#         name = request.form.get('name')
#         category = request.form.get('category')
#         new_categoy = request.form.get('new_categoy')
#         category = category or new_categoy
#         price = request.form.get('price')
#         stock = request.form.get('stock')
#         description = request.form.get('description')
#         image = request.files.get('image')
#         img_name = image.filename
#         stored_name = str(uuid.uuid1()) + "_" + img_name
#         img_path = os.path.join('static','images','products',stored_name)
#         image.save(img_path)
#         # store data in table
        
        
        
# @app.route('/admin/category')
# def admin_category():
#     if request.method == 'GET':
#         return render_template('admin/category.html')

# @app.route('/admin/orders')
# def admin_orders():
#     if request.method == 'GET':
#         return render_template('admin/orders.html')

# @app.route('/admin/users')
# def admin_users():
#     if request.method == 'GET':
#         return render_template('admin/users.html')
# @app.route('/logout')
# def logout():
#     pass

# if __name__ == "__main__":
#     print(createTables())
#     app.run(host="0.0.0.0",
#             port=5002,
#             debug=True)