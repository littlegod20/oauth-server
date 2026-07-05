import { Request, Response, Router } from "express";
import { createAuthCode, createTokens, findAuthCode, findClientByClient_Id, findToken, findTokenByAcess, findTokenByRefresh, findUserById, registerClient, revokeToken, useAuthCode } from "../services/auth.service";
import crypto from 'crypto'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import { requireAuth } from "../middleware/requireAuth";
import { JwtPayload } from "../types";

const router = Router()

function escapeHtml(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
}

function renderConsentScreen(options: {
    clientName: string
    clientId: string
    redirectUri: string
    scope: string
    userId: string
    authorizeUrl: string
}): string {
    const { clientName, clientId, redirectUri, scope, userId, authorizeUrl } = options
    const scopes = scope.split(/\s+/).filter(Boolean)
    const scopeItems = scopes.length
        ? scopes.map((item) => `<li><span class="scope-badge">${escapeHtml(item)}</span></li>`).join('')
        : `<li><span class="scope-badge">${escapeHtml(scope)}</span></li>`
    const denyUrl = `${escapeHtml(redirectUri)}?error=access_denied`

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Authorize ${escapeHtml(clientName)}</title>
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background: linear-gradient(160deg, #eef2ff 0%, #f8fafc 45%, #f1f5f9 100%);
            color: #0f172a;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
            line-height: 1.5;
        }

        .card {
            width: 100%;
            max-width: 440px;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 16px;
            box-shadow: 0 4px 6px -1px rgba(15, 23, 42, 0.06), 0 20px 40px -12px rgba(15, 23, 42, 0.12);
            overflow: hidden;
        }

        .card-header {
            padding: 2rem 2rem 1.25rem;
            text-align: center;
            border-bottom: 1px solid #f1f5f9;
        }

        .app-icon {
            width: 56px;
            height: 56px;
            margin: 0 auto 1rem;
            border-radius: 14px;
            background: linear-gradient(135deg, #4f46e5, #6366f1);
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            font-size: 1.5rem;
            font-weight: 700;
            letter-spacing: -0.02em;
        }

        .card-header h1 {
            font-size: 1.25rem;
            font-weight: 600;
            color: #0f172a;
            margin-bottom: 0.5rem;
        }

        .card-header p {
            font-size: 0.9375rem;
            color: #64748b;
        }

        .card-header strong {
            color: #334155;
            font-weight: 600;
        }

        .card-body {
            padding: 1.5rem 2rem;
        }

        .section-label {
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94a3b8;
            margin-bottom: 0.75rem;
        }

        .scope-list {
            list-style: none;
            display: flex;
            flex-direction: column;
            gap: 0.5rem;
        }

        .scope-badge {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.5rem 0.75rem;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            font-size: 0.875rem;
            color: #334155;
            width: 100%;
        }

        .scope-badge::before {
            content: "";
            width: 6px;
            height: 6px;
            border-radius: 50%;
            background: #6366f1;
            flex-shrink: 0;
        }

        .card-footer {
            padding: 1.25rem 2rem 2rem;
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 100%;
            padding: 0.75rem 1.25rem;
            border-radius: 10px;
            font-size: 0.9375rem;
            font-weight: 600;
            text-decoration: none;
            cursor: pointer;
            transition: background 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease;
            border: none;
        }

        .btn-approve {
            background: #4f46e5;
            color: #ffffff;
        }

        .btn-approve:hover {
            background: #4338ca;
            box-shadow: 0 4px 12px rgba(79, 70, 229, 0.35);
        }

        .btn-deny {
            background: #ffffff;
            color: #64748b;
            border: 1px solid #e2e8f0;
        }

        .btn-deny:hover {
            background: #f8fafc;
            border-color: #cbd5e1;
            color: #475569;
        }

        .disclaimer {
            margin-top: 0.5rem;
            font-size: 0.8125rem;
            color: #94a3b8;
            text-align: center;
        }
    </style>
</head>
<body>
    <main class="card">
        <header class="card-header">
            <div class="app-icon" aria-hidden="true">${escapeHtml(clientName.charAt(0).toUpperCase())}</div>
            <h1>Authorize application</h1>
            <p><strong>${escapeHtml(clientName)}</strong> is requesting access to your account</p>
        </header>

        <section class="card-body">
            <p class="section-label">Requested permissions</p>
            <ul class="scope-list">${scopeItems}</ul>
        </section>

        <footer class="card-footer">
            <form method="POST" action="${escapeHtml(authorizeUrl)}">
                <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
                <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
                <input type="hidden" name="scope" value="${escapeHtml(scope)}" />
                <input type="hidden" name="user_id" value="${escapeHtml(userId)}" />
                <button type="submit" class="btn btn-approve">Allow access</button>
            </form>
            <a href="${denyUrl}" class="btn btn-deny">Deny</a>
            <p class="disclaimer">Only approve if you trust this application.</p>
        </footer>
    </main>
</body>
</html>`
}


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

    res.status(200).send(
        renderConsentScreen({
            clientName: client.name,
            clientId: client_id as string,
            redirectUri: redirect_uri as string,
            scope: scope as string,
            userId: process.env.USER_ID!,
            authorizeUrl: 'http://localhost:3000/api/v1/authorize',
        })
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