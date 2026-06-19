import { Request, Response, Router } from "express";
import { createAuthCode, createTokens, findAuthCode, findClientByClient_Id, findToken, findTokenByAcess, findTokenByRefresh, findUserById, registerClient, revokeToken, useAuthCode } from "../services/auth.service";
import crypto from 'crypto'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import { requireAuth } from "../middleware/requireAuth";
import { JwtPayload } from "../types";

const router = Router()


router.post('/register', async (req:Request, res:Response)=>{
    const {name, redirect_uri} = req.body

    if (!name || !redirect_uri) {
        return res.status(400).json({message: 'Missing required values: name, redirect_uri'})
    }

    const data = await registerClient(name, redirect_uri)

    res.status(201).json({message:'Success', data})
})


router.get('/authorize', async (req:Request, res:Response)=>{
    const {client_id, redirect_uri, scope} = req.query

    if(!client_id || !redirect_uri || !scope){
        return res.status(400).json({message:'Missing required values: client_id, redirect_uri, scope'})
    }

    const client = await findClientByClient_Id(client_id as string)

    if (!client){
        return res.status(404).json({message:'Client not found'})
    }

    // check redirect uri matches client redirect in db
    if(client.redirect_uri !== redirect_uri){
        return res.status(400).json({message:'Mismatch in redirect_uri'})
    }

    const user_id = "f0c25ac2-f555-4671-86d0-667ce15693c6"

    // return consent screen
    res.status(200).send(
        `
        <!DOCTYPE html>
        <html>
        <body>
            <h1>${client.name} wants to access your account</h1>
            <p>Scope requested: ${scope}</p>
            <form method="POST" action="http://localhost:3000/api/v1/authorize">
            <input type="hidden" name="client_id" value="${client_id}" />
            <input type="hidden" name="redirect_uri" value="${redirect_uri}" />
            <input type="hidden" name="scope" value="${scope}" />
            <input type="hidden" name="user_id" value="${user_id}" />
            <button type="submit">Approve</button>
            </form>
        </body>
        </html>
        `
    )
})


router.post('/authorize', async (req:Request, res:Response)=>{
    const {client_id, redirect_uri, scope, user_id} = req.body

    if (!client_id || !redirect_uri || !scope || !user_id){
        return res.status(400).json({message: 'Missing required values: client_id, redirect_uri, scope, user_id'})
    }

    const client = await findClientByClient_Id(client_id)
    if (!client) {
        return res.status(404).json({ message: 'Client not found' })
    }

    // generate auth code and expiry date
    const code = crypto.randomBytes(32).toString('hex')
    const expires_at = new Date(Date.now() + 60000)

    // store code and expiry with other data
    const authCodeInput ={
        client_id: client.id,
        user_id,
        code,
        expires_at,
        is_used: false,
        scope
    }
   await createAuthCode(authCodeInput)

   res.redirect(`${redirect_uri}?code=${code}`)
})


router.post('/token', async (req:Request, res:Response) =>{
    const {grant_type, code, client_id, client_secret, redirect_uri, token} = req.body

    if (!grant_type || !client_id || !client_secret){
        return res.status(400).json({message: 'Missing required values: grant_type, client_id, client_secret'})
    }
    
    const client = await findClientByClient_Id(client_id)
   
    if(!client){
        return res.status(404).json({message:'Client not found'})
    }
    
    const isValid = await bcrypt.compare(client_secret, client.client_secret)

    if(!isValid){
        return res.status(401).json({message:'Invalid client secret'})
    }

    if (grant_type !== 'authorization_code' && grant_type !== 'refresh_token' && grant_type !== 'client_credentials') {
        return res.status(400).json({ message: 'Unsupported grant_type' })
    }

    switch(grant_type){
        case 'authorization_code':{

            if (!code || !redirect_uri){
                return res.status(400).json({message: 'Missing required values: code, redirect_uri'})
            }
            

            if (redirect_uri !== client.redirect_uri) {
                return res.status(400).json({ message: 'redirect_uri mismatch' })
            }

            const auth_code = await findAuthCode(code)

            if (!auth_code || auth_code.is_used || auth_code.client_id !== client.id || auth_code.expires_at < new Date()){
                return res.status(404).json({message:'Invalid or missing authorization code'})
            }

            // marking code as used
            await useAuthCode(auth_code.id)
            
            // generating access token and refresh token
             const access_token = jwt.sign({user_id: auth_code.user_id, client_id: client.id, scope: auth_code.scope}, process.env.JWT_SECRET!, {expiresIn:'15m'})
        
             const refresh_token = jwt.sign({user_id: auth_code.user_id, client_id: client.id, scope: auth_code.scope}, process.env.JWT_SECRET!, {expiresIn:'1d'})

             // storing the tokens
            const payload = {
                access_token,
                refresh_token,
                client_id: client.id,
                user_id: auth_code.user_id,
                scope: auth_code.scope,
                access_token_expires_at: new Date(Date.now() + 900000),
                refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                is_revoked: false
            }

            await createTokens(payload)

            res.status(201).json({access_token, refresh_token})
            break;
        }

        case 'refresh_token':
            if (!token){
                return res.status(401).json({message:'Missing token'})
            }

            try {
                
                const parsed_token = jwt.verify(token, process.env.JWT_SECRET!) as JwtPayload

                // fetch refresh token
                const token_from_db = await findTokenByRefresh(token)

                if (!token_from_db){
                    return res.status(401).json({message:'Refresh token not found'})
                }

                // verify if refresh token is_revoked
                if(token_from_db.is_revoked){
                    // a reuse detected, revoke family chain (re-auth)
                    return res.status(401).json({message:'Unauthenticated'})
                }

                // revoke refresh token if valid and issue new ones
                await revokeToken(token_from_db.id)

                // create new access token and refresh token family
                const access_token = jwt.sign({user_id: parsed_token.user_id, client_id: client.id, scope: parsed_token.scope}, process.env.JWT_SECRET!, {expiresIn:'15m'})
        
                const refresh_token = jwt.sign({user_id: parsed_token.user_id, client_id: client.id, scope: parsed_token.scope}, process.env.JWT_SECRET!, {expiresIn:'1d'})

                // storing the tokens
                const payload = {
                    access_token,
                    refresh_token,
                    client_id: client.id,
                    user_id: parsed_token.user_id,
                    scope: parsed_token.scope,
                    access_token_expires_at: new Date(Date.now() + 900000),
                    refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                    is_revoked: false
                }

                await createTokens(payload)

                res.status(201).json({access_token, refresh_token})
            
            } catch (error) {
                return res.status(401).json({ message: 'Invalid or expired refresh token' })
            }

            break;
        
        case 'client_credentials':{
            // generate tokens
            const access_token = jwt.sign({client_id:client.id, scope:'read'}, process.env.JWT_SECRET!,{expiresIn:'15m'})

            // storing the tokens
            const payload = {
                access_token,
                client_id: client.id,
                refresh_token:'',
                scope: 'read',
                access_token_expires_at: new Date(Date.now() + 900000),
                refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                is_revoked: false
            }

            await createTokens(payload)

            res.status(201).json({access_token})
            break;
        }
        default:
        // default logic
    }

})

router.get('/userinfo',requireAuth, async (req:Request, res:Response)=>{
    const user = req.user

    if(!user){
        return res.status(401).json({message:'Unauthenticated'})
    }

    // get user from database
    const userData = await findUserById(user.user_id ?? "")

    if (!userData){
        return res.status(404).json({message:'User not found'})
    }

    res.status(200).json({message:'User data retrieved', data:userData})
})

router.post('/revoke', async (req:Request, res:Response)=> {
    const {token, client_id, client_secret} = req.body

    if (!token || !client_id || !client_secret){
        return res.status(400).json({message:'Missing required values: token, client_id, client_secret'})
    }

    // verifying client
    const client = await findClientByClient_Id(client_id)
   
    if(!client){
        return res.status(404).json({message:'Client not found'})
    }
    
    const isValid = await bcrypt.compare(client_secret, client.client_secret)

    if(!isValid){
        return res.status(401).json({message:'Invalid client secret'})
    }

    const token_from_db = await findToken(token)

    if(!token_from_db){
        return res.status(404).json({message:'Token not found'})
    }

    // revoke token
    await revokeToken(token_from_db.id)

    res.status(200).json({message:'Token revoked successfully'})
})

export default router