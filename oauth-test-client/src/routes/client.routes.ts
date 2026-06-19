import axios from "axios";
import { Request, Response, Router } from "express";

const router = Router()

// login with oauth
router.get('/oauth', (req:Request, res:Response)=>{
    res.redirect(`http://localhost:3000/api/v1/authorize?client_id=${process.env.CLIENT_ID}&redirect_uri=${process.env.CALLBACK_URL}&scope=read`)
})

router.get(
    '/callback',
    async (req:Request, res:Response)=>{
        const {code} = req.query

        if(!code){
            return res.status(401).json({message:'Missing authorization code'})
        }

       try {
            const token_result = await axios.post(`http://localhost:3000/api/v1/token`, 
                {
                    grant_type:'authorization_code',
                    code,
                    client_id: process.env.CLIENT_ID,
                    client_secret:process.env.CLIENT_SECRET,
                    redirect_uri: process.env.CALLBACK_URL
                },
                {
                    headers:{
                        "Content-Type":"application/json"
                    }
                }
            )

            const {access_token} = token_result.data

            const userData = await axios.get('http://localhost:3000/api/v1/userinfo',{
                headers:{
                    Authorization: `Bearer ${access_token}`
                }
            })
            
            res.send(
                `
                <h1>Login successful!</h1>
                <pre>${JSON.stringify(userData.data, null, 2)}</pre>
                `
            )
       } catch (error) {
            console.error('OAuth flow failed', error)
            res.status(500).json({message: 'OAuth flow failed'})
       }
    }

)

export default router