
from getpass import getpass

from database import create_table
from auth import register_user, login_user


def main():

    create_table()

    while True:

        print("\n===== SECURE AUTHENTICATION =====")
        print("1. Register")
        print("2. Login")
        print("3. Exit")

        choice = input("Select option: ").strip()

        if choice == "1":

            username = input("Enter username: ").strip()

            password = getpass("Enter password: ")
            confirm = getpass("Confirm password: ")

            if password != confirm:
                print("Passwords do not match!")
                continue

            success, message = register_user(
                username,
                password
            )

            print(message)

        elif choice == "2":

            username = input("Username: ").strip()
            password = getpass("Password: ")

            success, message = login_user(
                username,
                password
            )

            print(message)

            if success:
                print("Welcome to your account!")

        elif choice == "3":

            print("Application closed.")
            break

        else:

            print("Invalid option!")


if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print("\nApplication closed.")
