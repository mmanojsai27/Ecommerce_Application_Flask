from database.connection import DatabaseConnection
from hmac import compare_digest
#Hmac is module is to generate hash based on the key and message. It is used to compare two hashes in a secure way to prevent timing attacks.

class AuthQueries:
    @staticmethod
    def insertUserRecord(name,email,phone,password_hash):
        with DatabaseConnection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO USERS(USERNAME,EMAIL,
                    PHONE,HASHPASSWORD,ROLE,IS_VERIFIED)
                    VALUES(%s,%s,%s,%s,"USER",FALSE)
                    """,(name,email,phone,password_hash),                    
                )
                user_id = cursor.lastrowid
            connection.commit()
            return user_id
    @staticmethod
    def getUserData(email):
        with DatabaseConnection() as connection:
            with connection.cursor(dictionary=True,
                                   buffered=True) as cursor:
                cursor.execute(
                    """SELECT USERID AS userid,
                    USERNAME as username,EMAIL as email,
                    HASHPASSWORD AS hashpassword,
                    ROLE AS role,
                    IS_ACTIVE AS is_active,
                    IS_VERIFIED AS is_verified
                    FROM USERS
                    WHERE EMAIL = %s""",(email,),
                )
                return cursor.fetchone()
    @staticmethod
    def saveVerificationCode(user_id,code_hash):
        with DatabaseConnection() as connection:
            #This query generates and stores a new otp for user
            #while preventing them from requesting new codes
            #too quickly
            with connection.cursor() as cursor:
                cursor.execute(
                    """UPDATE USERS SET OTP_HASH=%s,
                    OTP_EXPIRES_AT=UTC_TIMESTAMP() + 
                    INTERVAL 10 MINUTE,
                    OTP_ATTEMPTS=0 WHERE USERID=%s
                    AND ROLE ='USER' AND IS_ACTIVE=TRUE
                    AND IS_VERIFIED=FALSE
                    AND (OTP_EXPIRES_AT IS NULL
                    OR OTP_EXPIRES_AT <= UTC_TIMESTAMP() +
                    INTERVAL 9 MINUTE)""",(code_hash,user_id),)
                saved = cursor.rowcount == 1
                connection.commit()
                return saved
    @staticmethod
    #Email OTP Verification after Registration
    #Finds an Eligble user
    #Locks the user row during the verification
    #Compares the hashes
    #Saves the result
    def verifyCode(user_id,code_hash):
        with DatabaseConnection() as connection:
            with connection.cursor(dictionary=True) as cursor:
                cursor.execute(
                    """SELECT OTP_HASH AS otp_hash FROM USERS
                    WHERE USERID = %s AND ROLE = 'USER'
                    AND IS_ACTIVE = TRUE
                    AND IS_VERIFIED = FALSE
                    AND OTP_EXPIRES_AT> UTC_TIMESTAMP()
                    AND OTP_ATTEMPTS < 5 FOR UPDATE
                    """,(user_id,),
                    )
                pending_user = cursor.fetchone()
                if pending_user is None:
                    return False
                verified = compare_digest(pending_user['otp_hash'],
                                              code_hash)
                if verified:
                    cursor.execute(
                        """UPDATE USERS SET IS_VERIFIED = TRUE,
                        OTP_HASH=NULL,
                        OTP_EXPIRES_AT=NULL,
                        OTP_ATTEMPTS=0
                        WHERE USERID = %s""",(user_id,),
                        )
                else:
                    cursor.execute(
                        """UPDATE USERS SET OTP_ATTEMPTS=
                        OTP_ATTEMPTS+1
                        WHERE USERID = %s""",(user_id,),
                        )
            connection.commit()
            return verified

#Define Active products
def get_active_products(category="",search=""):
    query = """
        SELECT PRODUCTID AS id,
               PRODUCTNAME AS name,
               CATEGORY AS category,
               SALEPRICE AS price,
               COALESCE(QUANTITY, 0) AS quantity,
               STOREDPATH AS image_path
        FROM PRODUCTS
        WHERE IS_ACTIVE = TRUE
    """
    params = []
    #to add up the categories
    if category:
        query += " AND TRIM(CATEGORY) = %s"
        params.append(category)
    if search:
        query+= " AND LOCATE(LOWER(%s),LOWER(PRODUCTNAME)) >0" 
        params.append(search)
    query += " ORDER BY PRODUCTID DESC"
    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(query, tuple(params))
            return cursor.fetchall()
#View a product
def get_product_by_id(product_id):
    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """SELECT PRODUCTID AS id,
                PRODUCTNAME AS name,
                DESCRIPTION AS description,
                CATEGORY AS category,
                SALEPRICE AS price,
                COALESCE(QUANTITY,0) AS quantity,
                STOREDPATH AS image_path
                FROM PRODUCTS WHERE PRODUCTID =%s
                AND IS_ACTIVE = TRUE 
                LIMIT 1""",(product_id,),
            )
            return cursor.fetchone()

def get_product_categories():
    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            #Fetches unique alphabetical list of non-empty
            #product categories
            cursor.execute(
                """SELECT DISTINCT TRIM(CATEGORY) AS category
                FROM PRODUCTS
                WHERE IS_ACTIVE = TRUE
                AND TRIM(CATEGORY) <> ''
                ORDER BY category"""
            )
            return cursor.fetchall()
        