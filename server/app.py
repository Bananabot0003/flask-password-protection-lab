#!/usr/bin/env python3

from flask import request, session
from flask_restful import Resource

from config import app, db, api
from models import User, UserSchema

class ClearSession(Resource):

    def delete(self):
    
        session['page_views'] = None
        session['user_id'] = None

        return {}, 204

class Signup(Resource):

    def post(self):
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')

        if not isinstance(username, str) or not username.strip():
            return {'error': 'Username is required'}, 400

        if not isinstance(password, str) or not password:
            return {'error': 'Password is required'}, 400

        username = username.strip()

        if User.query.filter_by(username=username).first():
            return {'error': 'Username already exists'}, 409

        user = User(username=username)

        try:
            user.password_hash = password
        except ValueError as error:
            return {'error': str(error)}, 400

        db.session.add(user)
        db.session.commit()

        session.clear()
        session['user_id'] = user.id

        return UserSchema().dump(user), 201


class Login(Resource):

    def post(self):
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')

        if not isinstance(username, str):
            return {'error': 'Invalid username or password'}, 401

        user = User.query.filter_by(username=username).first()

        if user is None or not user.authenticate(password):
            return {'error': 'Invalid username or password'}, 401

        session.clear()
        session['user_id'] = user.id

        return UserSchema().dump(user), 200


class Logout(Resource):

    def delete(self):
        session.clear()
        return {}, 204


class CheckSession(Resource):

    def get(self):
        user_id = session.get('user_id')

        if user_id is not None:
            user = db.session.get(User, user_id)

            if user is not None:
                return UserSchema().dump(user), 200

        session.pop('user_id', None)
        return {}, 204


api.add_resource(Signup, '/signup')
api.add_resource(Login, '/login')
api.add_resource(Logout, '/logout')
api.add_resource(CheckSession, '/check_session')

api.add_resource(ClearSession, '/clear', endpoint='clear')

if __name__ == '__main__':
    app.run(port=5555, debug=True)
