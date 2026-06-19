import { getPool } from "../config/db"
import crypto from 'crypto'
import bcrypt from 'bcrypt'


export const registerClient = async (name:string, redirectUri:string) =>{
    const pool = getPool()
    try {
        // generate the client_id and client_secret
        const client_id = crypto.randomUUID()
        const client_secret = crypto.randomBytes(32).toString('hex')
        
        // hash the secret
        const hashed_secret = await bcrypt.hash(client_secret, 10)

        //store client data in db
        await pool.query(
            `
            INSERT INTO clients (name, redirect_uri, client_id, client_secret)
            VALUES ($1, $2, $3, $4)
            `,
            [
                name,
                redirectUri,
                client_id,
                hashed_secret
            ]
        )

        return {client_id, client_secret}
    } catch (error) {
        console.error('Failed to save client data')
        throw error
    }
}

export const findClientByClient_Id = async(client_id:string)=>{
    const pool = getPool()
    try {
        const result = await pool.query(`SELECT * FROM clients WHERE client_id=$1`,[client_id])
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching client data', error)
        throw error
    }
}

export const createAuthCode = async (authCodeInput:{client_id:string, user_id:string, code:string, scope:string, expires_at:Date, is_used:boolean})=>{
    const pool = getPool()
    try {
        const result = await pool.query(
            `
            INSERT INTO auth_codes (client_id, user_id, code, scope, expires_at, is_used)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING *
            `,
            [
                authCodeInput.client_id,
                authCodeInput.user_id,
                authCodeInput.code,
                authCodeInput.scope,
                authCodeInput.expires_at,
                authCodeInput.is_used
            ]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Auth code creation failed')
        throw error
    }
}

export const findAuthCode = async (code:string) =>{
    const pool = getPool()

    try {
        const result = await pool.query(
            `
            SELECT * FROM auth_codes WHERE code=$1
            `,
            [code]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching authcode', error)
        throw error
    }
}

export const useAuthCode = async (id:string) =>{
    const pool = getPool()
    try {
        const result = await pool.query(
            `
            UPDATE auth_codes
            SET is_used=$1
            WHERE id=$2
            RETURNING *
            `,
            [
                true,
                id
            ]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error updating authcode', error)
        throw error
    }
}

export const createTokens = async(payload:{access_token:string, refresh_token:string, client_id:string, user_id?:string, scope:string, access_token_expires_at:Date, refresh_token_expires_at:Date, is_revoked:boolean})=>{
    const pool = getPool()
    try {
        const result = await pool.query(
            `
            INSERT INTO tokens (access_token, refresh_token, client_id, user_id, scope, access_token_expires_at, refresh_token_expires_at, is_revoked)
            VALUES($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING *
            `,
            [
                payload.access_token,
                payload.refresh_token,
                payload.client_id,
                payload.user_id,
                payload.scope,
                payload.access_token_expires_at,
                payload.refresh_token_expires_at,
                payload.is_revoked
            ]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error creating token', error)
        throw error
    }
}

export const findTokenByAcess = async (access_token:string) =>{
    const pool = getPool()
    try {
        const result = await pool.query(`SELECT * FROM tokens WHERE access_token=$1`, [access_token])
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching token', error)
        throw error
    }
}


export const findUserById = async (user_id:string) => {
    const pool = getPool()

    try {
        const result = await pool.query(
            `
            SELECT id, email, created_at FROM users WHERE id=$1
            `,
            [user_id]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching user', error)
        throw error   
    }
}

export const findTokenByRefresh = async (refresh_token:string) =>{
    const pool = getPool()

    try {
        const result = await pool.query(
            `
            SELECT * FROM tokens WHERE refresh_token=$1
            `, [refresh_token]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching token', error)
        throw error     
    }
}

export const findToken = async (token:string) => {
    const pool = getPool()

    try {
        const result = await pool.query(
            `
            SELECT * FROM tokens WHERE refresh_token=$1 OR access_token=$1
            `, [token]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error fetching token', error)
        throw error     
    }
}


export const revokeToken = async (id:string) => {
    const pool = getPool()

    try {
        const result = await pool.query(
            `
            UPDATE tokens
            SET is_revoked=$1
            WHERE id=$2
            RETURNING *
            `, [true, id]
        )
        return result.rows[0]
    } catch (error) {
        console.error('Error revoking token', error)
        throw error     
    }
}